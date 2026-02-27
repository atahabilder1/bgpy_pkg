#!/usr/bin/env python3
"""
BGPSentry Dataset Generator — Trace-Driven Edition

Generates a labeled dataset of BGP announcements with individual AS observations.
Each AS (RPKI and non-RPKI) gets its own JSON file with the announcements it observed.

Every dataset component is traceable to real-world data:
- Topology: CAIDA AS Relationships (stratified hierarchical sampling)
- RPKI: Real-world ROV deployment from rov-collector (6 sources)
- Prefix counts: Proportional to AS type (stub/multihomed/transit/clique)
- Propagation: Gao-Rexford model (bgpy SimulationEngine)
- Only attack *injection* is simulated (standard in BGP security research)

Attack Types:
- PREFIX_HIJACK: Attacker announces the same prefix as victim
- SUBPREFIX_HIJACK: Attacker announces a more specific subprefix
- BOGON_INJECTION: Attacker announces reserved/private IP space
- ROUTE_FLAPPING: Attacker causes route instability

Output Structure:
    dataset/caida_200/
    ├── observations/            # Individual AS observations (ALL nodes, real ASNs)
    │   ├── AS7018.json         # AT&T (RPKI validator)
    │   ├── AS13335.json        # Cloudflare (RPKI validator)
    │   └── ...
    ├── ground_truth/            # Attack labels
    │   ├── ground_truth.csv
    │   ├── ground_truth.json
    │   └── as_classification.json
    ├── as_classification.json   # Real RPKI data from rov-collector
    └── README.md

Usage:
    python generate_rpki_dataset.py                                          # default 200 nodes
    python generate_rpki_dataset.py --nodes 200 --attacks-per-type 5 --seed 42
    python generate_rpki_dataset.py --nodes 15 --small --seed 42             # small mode (10-25 nodes)
    python generate_rpki_dataset.py --topology ASN                           # Zoo (legacy)
"""

import math
import re
import json
import random
import shutil
import argparse
import ipaddress
from pathlib import Path
from datetime import datetime
from typing import Dict, List, FrozenSet, Optional
from collections import defaultdict, deque

from roa_checker import ROA
from ipaddress import ip_network

from bgpy.simulation_engine import ROV, BGP, SimulationEngine, Announcement
from bgpy.simulation_framework import (
    ScenarioConfig,
    PrefixHijack,
    SubprefixHijack,
    BogonInjection,
    RouteFlapping,
    ValidPrefix,
)
from bgpy.simulation_framework.scenarios.custom_scenarios.victims_prefix import VictimsPrefix
from bgpy.as_graphs import (
    ASGraph,
    ASGraphInfo,
    CAIDAASGraphConstructor,
    CustomerProviderLink as CPLink,
    PeerLink,
)
from bgpy.shared.enums import Timestamps, Relationships, Prefixes, ASGroups
from bgpy.utils import get_real_world_rov_asn_cls_dict

# Path to Topology Zoo GML files bundled with bgpy
TOPOLOGY_DIR = Path(__file__).parent / "bgpy" / "as_graphs" / "topologies"

# Available Zoo topologies: name -> GML filename
ZOO_TOPOLOGIES = {
    "ASN": "ASN/ASN.gml",
    "Vlt": "Vlt/Vlt.gml",
    "Tiscali": "Tiscali/Tiscali.gml",
}

# Reserved/bogon ranges for bogon injection attacks
BOGON_RANGES = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",   # RFC 6598 Shared Address Space
    "198.18.0.0/15",   # RFC 2544 Benchmarking
]


# ── CAIDA Subgraph Extraction (Stratified Hierarchical Sampling) ────
# Extracts a connected subgraph from the full CAIDA AS-level topology
# (~73K real ASes) using stratified sampling that preserves the Internet's
# hierarchical tier structure.


def _union_find_components(asns: set[int], adjacency: dict[int, set[int]]) -> list[set[int]]:
    """Find connected components using union-find."""
    parent: dict[int, int] = {a: a for a in asns}
    rank: dict[int, int] = {a: 0 for a in asns}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: int, y: int) -> None:
        rx, ry = find(x), find(y)
        if rx == ry:
            return
        if rank[rx] < rank[ry]:
            rx, ry = ry, rx
        parent[ry] = rx
        if rank[rx] == rank[ry]:
            rank[rx] += 1

    for asn in asns:
        for neighbor_asn in adjacency.get(asn, set()):
            if neighbor_asn in asns:
                union(asn, neighbor_asn)

    components: dict[int, set[int]] = defaultdict(set)
    for asn in asns:
        components[find(asn)].add(asn)
    return list(components.values())


def extract_caida_subgraph(
    max_size: int = 200,
    seed_asn: Optional[int] = None,
) -> tuple[ASGraphInfo, set[int], "ASGraph"]:
    """Extract a connected subgraph via stratified hierarchical sampling.

    Algorithm:
    1. Build full CAIDA graph, access pre-computed tier groups
    2. Sample proportionally: ALL input_clique, ~10% transit, ~15% multihomed,
       fill remaining with stubs
    3. Bridge reconnection: union-find to detect components, BFS shortest paths
       between components (budget: 15% of max_size)
    4. Extract links where BOTH endpoints are in the subgraph

    Args:
        max_size: Maximum number of ASes in the subgraph.
        seed_asn: Ignored (kept for CLI compat). Sampling is stratified.

    Returns:
        (ASGraphInfo, set_of_real_asns, full_graph) — subgraph info, ASN set,
        and full graph reference (caller should del when done).
    """
    print(f"\n[CAIDA] Building full CAIDA AS topology...")
    full_graph = CAIDAASGraphConstructor().run()
    print(f"[CAIDA] Full topology: {len(full_graph.as_dict)} ASes")

    # Access pre-computed tier groups (ASN sets)
    clique_asns = set(full_graph.asn_groups.get(ASGroups.INPUT_CLIQUE.value, frozenset()))
    # "etc" = transit ASes that aren't input_clique, stub, or multihomed
    etc_asns = set(full_graph.asn_groups.get(ASGroups.ETC.value, frozenset()))
    mh_asns = set(full_graph.asn_groups.get(ASGroups.MULTIHOMED.value, frozenset()))
    stub_asns = set(full_graph.asn_groups.get(ASGroups.STUBS.value, frozenset()))

    print(f"[CAIDA] Tier distribution in full graph:")
    print(f"    Input clique: {len(clique_asns)}")
    print(f"    Transit (etc): {len(etc_asns)}")
    print(f"    Multihomed: {len(mh_asns)}")
    print(f"    Stubs: {len(stub_asns)}")

    # Stratified sampling: preserve tier ratios
    # Always include ALL input_clique ASes
    sampled: set[int] = set(clique_asns)
    budget = max_size - len(sampled)

    # ~10% transit
    transit_quota = min(max(1, int(budget * 0.15)), len(etc_asns))
    transit_sample = set(random.sample(sorted(etc_asns), transit_quota)) if etc_asns else set()
    sampled.update(transit_sample)
    budget -= len(transit_sample)

    # ~15% multihomed
    mh_quota = min(max(1, int(budget * 0.20)), len(mh_asns))
    mh_sample = set(random.sample(sorted(mh_asns), mh_quota)) if mh_asns else set()
    sampled.update(mh_sample)
    budget -= len(mh_sample)

    # Fill remaining with stubs
    stub_quota = min(budget, len(stub_asns))
    stub_sample = set(random.sample(sorted(stub_asns), stub_quota)) if stub_asns else set()
    sampled.update(stub_sample)

    print(f"[CAIDA] Stratified sample: {len(sampled)} ASes")
    print(f"    Clique: {len(clique_asns)}, Transit: {len(transit_sample)}, "
          f"Multihomed: {len(mh_sample)}, Stubs: {len(stub_sample)}")

    # Build adjacency for subgraph connectivity check
    full_adjacency: dict[int, set[int]] = defaultdict(set)
    for asn in full_graph.as_dict:
        as_obj = full_graph.as_dict[asn]
        for n in as_obj.neighbors:
            full_adjacency[asn].add(n.asn)

    # Bridge reconnection: detect disconnected components, add bridge ASes
    def _rebuild_subgraph_adj(current_sampled):
        adj = defaultdict(set)
        for asn in current_sampled:
            for neighbor_asn in full_adjacency[asn]:
                if neighbor_asn in current_sampled:
                    adj[asn].add(neighbor_asn)
                    adj[neighbor_asn].add(asn)
        return adj

    subgraph_adj = _rebuild_subgraph_adj(sampled)
    components = _union_find_components(sampled, subgraph_adj)
    # Use generous bridge budget (up to 50% of max_size) to ensure connectivity
    bridge_budget = int(max_size * 0.50)
    bridges_added = 0

    if len(components) > 1:
        print(f"[CAIDA] {len(components)} disconnected components, reconnecting...")
        # Sort components largest-first; connect each smaller component to the largest
        components.sort(key=len, reverse=True)
        main_component = set(components[0])

        for comp in components[1:]:
            if bridges_added >= bridge_budget:
                break
            # BFS in full graph from any node in comp to find shortest path
            # to any node in main_component
            start = next(iter(comp))
            visited_bfs: dict[int, int | None] = {start: None}
            queue_bfs: deque[int] = deque([start])
            found_target: int | None = None

            while queue_bfs and found_target is None:
                current = queue_bfs.popleft()
                for neighbor_asn in full_adjacency.get(current, set()):
                    if neighbor_asn in visited_bfs:
                        continue
                    visited_bfs[neighbor_asn] = current
                    if neighbor_asn in main_component:
                        found_target = neighbor_asn
                        break
                    queue_bfs.append(neighbor_asn)

            if found_target is not None:
                # Trace path and add intermediate ASes
                path_asn = found_target
                while path_asn is not None:
                    if path_asn not in sampled:
                        sampled.add(path_asn)
                        bridges_added += 1
                    path_asn = visited_bfs[path_asn]
                # Merge this component into main
                main_component = main_component | comp

        # Verify connectivity after bridging
        subgraph_adj2 = _rebuild_subgraph_adj(sampled)
        final_components = _union_find_components(sampled, subgraph_adj2)
        print(f"[CAIDA] After bridging: {len(final_components)} component(s), "
              f"{bridges_added} bridge ASes added")

    subgraph_asns = frozenset(sampled)

    # Reconstruct links (only where BOTH endpoints are in subgraph)
    cp_links: set[CPLink] = set()
    peer_links_set: set[PeerLink] = set()

    for asn in subgraph_asns:
        as_obj = full_graph.as_dict[asn]
        for provider in as_obj.providers:
            if provider.asn in subgraph_asns:
                cp_links.add(CPLink(customer_asn=asn, provider_asn=provider.asn))
        for customer in as_obj.customers:
            if customer.asn in subgraph_asns:
                cp_links.add(CPLink(customer_asn=customer.asn, provider_asn=asn))
        for peer in as_obj.peers:
            if peer.asn in subgraph_asns:
                peer_links_set.add(PeerLink(as_obj.asn, peer.asn))

    # Filter input_clique and IXP ASNs to subgraph
    input_clique_asns = frozenset(
        asn for asn in subgraph_asns if full_graph.as_dict[asn].input_clique
    )
    ixp_asns = frozenset(
        asn for asn in subgraph_asns if full_graph.as_dict[asn].ixp
    )

    # Compute topology stats
    stubs_count = sum(
        1 for asn in subgraph_asns
        if full_graph.as_dict[asn].stub
    )
    transit_count = sum(
        1 for asn in subgraph_asns
        if full_graph.as_dict[asn].transit
    )
    mh_count = sum(
        1 for asn in subgraph_asns
        if full_graph.as_dict[asn].multihomed
    )

    print(f"[CAIDA] Subgraph: {len(subgraph_asns)} ASes (stratified sampling)")
    print(f"[CAIDA] Subgraph links: {len(cp_links)} CP + {len(peer_links_set)} peer")
    print(f"[CAIDA] Input clique: {len(input_clique_asns)}, Transit: {transit_count}, "
          f"Multihomed: {mh_count}, Stubs: {stubs_count}")

    # Find ASes that appear in no link (disconnected singleton components)
    linked_asns: set[int] = set()
    for link in cp_links:
        linked_asns.add(link.customer_asn)
        linked_asns.add(link.provider_asn)
    for link in peer_links_set:
        linked_asns.update(link.asns)
    unlinked = frozenset(subgraph_asns - linked_asns)
    if unlinked:
        print(f"[CAIDA] {len(unlinked)} ASes have no links in subgraph (added as unlinked)")

    as_graph_info = ASGraphInfo(
        customer_provider_links=frozenset(cp_links),
        peer_links=frozenset(peer_links_set),
        input_clique_asns=input_clique_asns,
        ixp_asns=ixp_asns,
        unlinked_asns=unlinked,
    )

    return as_graph_info, set(subgraph_asns), full_graph


def extract_small_caida_subgraph(
    max_size: int = 15,
    seed_asn: Optional[int] = None,
) -> tuple[ASGraphInfo, set[int], "ASGraph"]:
    """Extract a small (10-25 node) connected subgraph via top-down hierarchical walk.

    Standard stratified sampling requires ALL ~19 input_clique ASes, making
    the minimum subgraph ~30+ nodes.  For 10-25 nodes we instead:
      1. Pick 2-3 Tier-1 ASes (not all 19)
      2. Walk down to 1-2 direct transit customers per Tier-1
      3. Fill remaining budget with multihomed/stub customers
    Connectivity is guaranteed by construction (every child has a parent in
    the set).  The returned ASGraphInfo overrides input_clique_asns to only
    the 2-3 selected Tier-1 ASes.

    Args:
        max_size: Target number of ASes (10-25 recommended).
        seed_asn: Ignored (kept for CLI compat).

    Returns:
        (ASGraphInfo, set_of_real_asns, full_graph)
    """
    print(f"\n[CAIDA-SMALL] Building full CAIDA AS topology...")
    full_graph = CAIDAASGraphConstructor().run()
    print(f"[CAIDA-SMALL] Full topology: {len(full_graph.as_dict)} ASes")

    clique_asns = set(full_graph.asn_groups.get(ASGroups.INPUT_CLIQUE.value, frozenset()))
    etc_asns = set(full_graph.asn_groups.get(ASGroups.ETC.value, frozenset()))
    mh_asns = set(full_graph.asn_groups.get(ASGroups.MULTIHOMED.value, frozenset()))
    stub_asns = set(full_graph.asn_groups.get(ASGroups.STUBS.value, frozenset()))

    # Step 1: Pick 2-3 Tier-1 ASes
    num_clique = min(random.randint(2, 3), len(clique_asns))
    selected_clique = set(random.sample(sorted(clique_asns), num_clique))
    sampled: set[int] = set(selected_clique)

    print(f"[CAIDA-SMALL] Selected {num_clique} Tier-1 ASes: {sorted(selected_clique)}")

    # Step 2: Walk down to direct transit customers (1-2 per Tier-1)
    transit_added = 0
    budget = max_size - len(sampled)
    for clique_asn in sorted(selected_clique):
        if budget <= 0:
            break
        as_obj = full_graph.as_dict[clique_asn]
        # Find transit customers of this Tier-1
        transit_customers = [
            c.asn for c in as_obj.customers
            if c.asn in etc_asns and c.asn not in sampled
        ]
        random.shuffle(transit_customers)
        n_pick = min(random.randint(1, 2), len(transit_customers), budget)
        for t_asn in transit_customers[:n_pick]:
            sampled.add(t_asn)
            transit_added += 1
            budget -= 1

    print(f"[CAIDA-SMALL] Added {transit_added} transit customers")

    # Step 3: Fill remaining with multihomed/stub customers of nodes already in set
    # Walk one more level down
    mh_added = 0
    stub_added = 0
    parent_asns = sorted(sampled)  # snapshot before filling
    random.shuffle(parent_asns)

    for parent_asn in parent_asns:
        if budget <= 0:
            break
        as_obj = full_graph.as_dict[parent_asn]
        children = [c.asn for c in as_obj.customers if c.asn not in sampled]
        random.shuffle(children)
        for child_asn in children:
            if budget <= 0:
                break
            sampled.add(child_asn)
            budget -= 1
            if child_asn in mh_asns:
                mh_added += 1
            elif child_asn in stub_asns:
                stub_added += 1
            else:
                transit_added += 1

    print(f"[CAIDA-SMALL] After walk: {len(sampled)} ASes "
          f"(clique={num_clique}, transit={transit_added}, "
          f"multihomed={mh_added}, stubs={stub_added})")

    subgraph_asns = frozenset(sampled)

    # Reconstruct links (only where BOTH endpoints are in subgraph)
    cp_links: set[CPLink] = set()
    peer_links_set: set[PeerLink] = set()

    for asn in subgraph_asns:
        as_obj = full_graph.as_dict[asn]
        for provider in as_obj.providers:
            if provider.asn in subgraph_asns:
                cp_links.add(CPLink(customer_asn=asn, provider_asn=provider.asn))
        for customer in as_obj.customers:
            if customer.asn in subgraph_asns:
                cp_links.add(CPLink(customer_asn=customer.asn, provider_asn=asn))
        for peer in as_obj.peers:
            if peer.asn in subgraph_asns:
                peer_links_set.add(PeerLink(as_obj.asn, peer.asn))

    # Override input_clique to only the selected 2-3 Tier-1 ASes
    input_clique_asns = frozenset(selected_clique)
    ixp_asns = frozenset(
        asn for asn in subgraph_asns if full_graph.as_dict[asn].ixp
    )

    # Find unlinked ASes
    linked_asns: set[int] = set()
    for link in cp_links:
        linked_asns.add(link.customer_asn)
        linked_asns.add(link.provider_asn)
    for link in peer_links_set:
        linked_asns.update(link.asns)
    unlinked = frozenset(subgraph_asns - linked_asns)

    # Topology stats
    stubs_count = sum(1 for asn in subgraph_asns if full_graph.as_dict[asn].stub)
    transit_count = sum(1 for asn in subgraph_asns if full_graph.as_dict[asn].transit)
    mh_count = sum(1 for asn in subgraph_asns if full_graph.as_dict[asn].multihomed)

    print(f"[CAIDA-SMALL] Subgraph: {len(subgraph_asns)} ASes (top-down walk)")
    print(f"[CAIDA-SMALL] Links: {len(cp_links)} CP + {len(peer_links_set)} peer")
    print(f"[CAIDA-SMALL] Input clique: {len(input_clique_asns)}, Transit: {transit_count}, "
          f"Multihomed: {mh_count}, Stubs: {stubs_count}")
    if unlinked:
        print(f"[CAIDA-SMALL] {len(unlinked)} ASes have no links in subgraph")

    as_graph_info = ASGraphInfo(
        customer_provider_links=frozenset(cp_links),
        peer_links=frozenset(peer_links_set),
        input_clique_asns=input_clique_asns,
        ixp_asns=ixp_asns,
        unlinked_asns=unlinked,
    )

    return as_graph_info, set(subgraph_asns), full_graph


def generate_small_prefix_assignments(
    as_graph: ASGraph,
    subgraph_asns: set[int],
) -> dict[int, list[str]]:
    """Assign reduced prefix counts for small (10-25 node) topologies.

    - Input clique: 3-5 prefixes (/16-/20)
    - Transit: 2-4 prefixes (/18-/24)
    - Multihomed: 1-2 prefixes (/22-/24)
    - Stubs: 1 prefix (/24)
    """
    allocator = _PrefixAllocator()
    assignments: dict[int, list[str]] = {}

    for asn in sorted(subgraph_asns):
        as_obj = as_graph.as_dict[asn]
        prefixes: list[str] = []

        if as_obj.input_clique:
            count = random.randint(3, 5)
            for _ in range(count):
                plen = random.choice([16, 17, 18, 19, 20])
                prefixes.append(allocator.allocate(plen))
        elif as_obj.transit and not as_obj.input_clique:
            count = random.randint(2, 4)
            for _ in range(count):
                plen = random.choice([18, 19, 20, 21, 22, 23, 24])
                prefixes.append(allocator.allocate(plen))
        elif as_obj.multihomed:
            count = random.randint(1, 2)
            for _ in range(count):
                plen = random.choice([22, 23, 24])
                prefixes.append(allocator.allocate(plen))
        else:
            # Stub: 1 prefix
            prefixes.append(allocator.allocate(24))

        assignments[asn] = prefixes

    total_prefixes = sum(len(v) for v in assignments.values())
    print(f"[PREFIX-SMALL] Assigned {total_prefixes} prefixes to {len(assignments)} ASes")
    return assignments


# ── Topology Graph Generation ─────────────────────────────────────────

def generate_topology_graph(
    as_graph_info: ASGraphInfo,
    subgraph_asns: set[int],
    rpki_asns: frozenset[int],
    full_graph: Optional["ASGraph"],
    output_dir: Path,
) -> dict:
    """Generate topology.json and topology.dot for small datasets.

    Produces:
    - Nodes list with ASN, type, RPKI status, degree, neighbors
    - Edges list with source, target, relationship
    - Adjacency list per ASN
    - DOT format string for Graphviz rendering
    - Summary stats

    Args:
        as_graph_info: The ASGraphInfo for the subgraph.
        subgraph_asns: Set of ASNs in the subgraph.
        rpki_asns: Set of RPKI-enabled ASNs.
        full_graph: Full CAIDA graph (for type lookup), or None.
        output_dir: Directory to save topology.json and topology.dot.

    Returns:
        The topology dict (also saved to disk).
    """
    # Build adjacency from links
    adjacency: dict[int, dict[str, list[int]]] = {
        asn: {"customers": [], "providers": [], "peers": []}
        for asn in subgraph_asns
    }

    edges: list[dict] = []
    for link in as_graph_info.customer_provider_links:
        if link.customer_asn in subgraph_asns and link.provider_asn in subgraph_asns:
            adjacency[link.customer_asn]["providers"].append(link.provider_asn)
            adjacency[link.provider_asn]["customers"].append(link.customer_asn)
            edges.append({
                "source": link.provider_asn,
                "target": link.customer_asn,
                "relationship": "customer-provider",
                "provider": link.provider_asn,
                "customer": link.customer_asn,
            })

    for link in as_graph_info.peer_links:
        asn_list = sorted(link.asns)
        if len(asn_list) == 2 and all(a in subgraph_asns for a in asn_list):
            adjacency[asn_list[0]]["peers"].append(asn_list[1])
            adjacency[asn_list[1]]["peers"].append(asn_list[0])
            edges.append({
                "source": asn_list[0],
                "target": asn_list[1],
                "relationship": "peer-peer",
            })

    # Build nodes list
    nodes: list[dict] = []
    for asn in sorted(subgraph_asns):
        adj = adjacency[asn]
        degree = len(adj["customers"]) + len(adj["providers"]) + len(adj["peers"])

        # Determine AS type
        if asn in as_graph_info.input_clique_asns:
            as_type = "clique"
        elif full_graph and asn in full_graph.as_dict:
            as_obj = full_graph.as_dict[asn]
            if as_obj.stub:
                as_type = "stub"
            elif as_obj.multihomed:
                as_type = "multihomed"
            elif as_obj.transit:
                as_type = "transit"
            else:
                as_type = "unknown"
        else:
            as_type = "unknown"

        neighbors = sorted(set(adj["customers"] + adj["providers"] + adj["peers"]))
        nodes.append({
            "asn": asn,
            "type": as_type,
            "rpki": asn in rpki_asns,
            "degree": degree,
            "neighbors": neighbors,
        })

    # Build DOT format string
    dot_lines = ['digraph topology {', '    rankdir=TB;', '    node [shape=box];', '']
    # Node declarations with styling
    for node in nodes:
        rpki_label = "RPKI" if node["rpki"] else "non-RPKI"
        style = 'style=filled,fillcolor=lightgreen' if node["rpki"] else 'style=filled,fillcolor=lightyellow'
        if node["type"] == "clique":
            style += ',shape=doubleoctagon'
        elif node["type"] == "transit":
            style += ',shape=hexagon'
        elif node["type"] == "multihomed":
            style += ',shape=ellipse'
        else:
            style += ',shape=box'
        dot_lines.append(
            f'    AS{node["asn"]} [label="AS{node["asn"]}\\n'
            f'{node["type"]}\\n{rpki_label}",{style}];'
        )
    dot_lines.append('')

    # Edge declarations
    for edge in edges:
        if edge["relationship"] == "customer-provider":
            dot_lines.append(
                f'    AS{edge["provider"]} -> AS{edge["customer"]} '
                f'[label="c-p",color=blue];'
            )
        else:
            dot_lines.append(
                f'    AS{edge["source"]} -> AS{edge["target"]} '
                f'[label="peer",color=red,dir=both,style=dashed];'
            )
    dot_lines.append('}')
    dot_string = '\n'.join(dot_lines)

    # Summary stats
    type_counts = {}
    for node in nodes:
        type_counts[node["type"]] = type_counts.get(node["type"], 0) + 1

    summary = {
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "cp_edges": sum(1 for e in edges if e["relationship"] == "customer-provider"),
        "peer_edges": sum(1 for e in edges if e["relationship"] == "peer-peer"),
        "tier_distribution": type_counts,
        "rpki_nodes": sum(1 for n in nodes if n["rpki"]),
        "non_rpki_nodes": sum(1 for n in nodes if not n["rpki"]),
    }

    topology = {
        "nodes": nodes,
        "edges": edges,
        "adjacency": {str(asn): adjacency[asn] for asn in sorted(subgraph_asns)},
        "dot": dot_string,
        "summary": summary,
    }

    # Save files
    with open(output_dir / "topology.json", 'w') as f:
        json.dump(topology, f, indent=2)

    with open(output_dir / "topology.dot", 'w') as f:
        f.write(dot_string)

    print(f"[TOPOLOGY] Saved topology.json and topology.dot ({len(nodes)} nodes, {len(edges)} edges)")
    return topology


# ── Community Generation Helper ─────────────────────────────────────

def _generate_communities(
    ann: Announcement,
    recv_relationship,
) -> list[str]:
    """Generate realistic BGP community strings for an announcement.

    - "no-export" for customer-learned routes
    - "<origin_asn>:100" informational origin community
    These are output-only — bgpy's engine doesn't process them.
    """
    communities: list[str] = []
    origin_asn = ann.origin
    communities.append(f"{origin_asn}:100")

    rel_name = recv_relationship.name if hasattr(recv_relationship, 'name') else str(recv_relationship)
    if rel_name in ("CUSTOMERS", "ORIGIN"):
        communities.append("no-export")

    return communities


# ── Real-World RPKI Data ─────────────────────────────────────────────
# Uses rov-collector (6 live sources including RoVista) to determine
# which ASNs have deployed RPKI/ROV in the real world.
# These ASes become blockchain validators in Proof of Population.

def get_rpki_asns_from_rov_collector(
    subgraph_asns: set[int],
) -> frozenset[int]:
    """Fetch real-world RPKI/ROV deployment data and filter to subgraph ASNs.

    Uses rov-collector which aggregates data from 6 sources:
    - RoVista (Li et al., IMC 2023)
    - APNIC
    - TMA
    - FRIENDS
    - IsBGPSafeYet
    - rpki.net

    RPKI-enabled ASes are the blockchain validators in Proof of Population.
    Non-RPKI ASes submit observations but cannot vote.

    Args:
        subgraph_asns: Set of ASNs in the subgraph to filter against.

    Returns:
        Frozen set of ASNs that have real-world RPKI/ROV deployment.
    """
    print(f"\n[RPKI] Fetching real-world ROV data from rov-collector...")
    print(f"[RPKI] Sources: RoVista, APNIC, TMA, FRIENDS, IsBGPSafeYet, rpki.net")

    rov_dict = get_real_world_rov_asn_cls_dict()
    print(f"[RPKI] Total ROV-enabled ASes worldwide: {len(rov_dict)}")

    # Filter to only ASNs in our subgraph
    rpki_asns = frozenset(asn for asn in rov_dict if asn in subgraph_asns)

    pct = len(rpki_asns) / len(subgraph_asns) * 100 if subgraph_asns else 0
    print(f"[RPKI] ROV-enabled ASes in subgraph: {len(rpki_asns)}/{len(subgraph_asns)} "
          f"({pct:.1f}%)")
    print(f"[RPKI] These {len(rpki_asns)} ASes are blockchain validators (Proof of Population)")
    print(f"[RPKI] The remaining {len(subgraph_asns) - len(rpki_asns)} ASes are observers")

    return rpki_asns


# ── Dynamic Prefix-to-AS Assignment ─────────────────────────────────
# Each AS gets a realistic number of prefixes based on its type.
# Prefixes are allocated sequentially from non-reserved IP space (44.0.0.0+).


class _PrefixAllocator:
    """Sequentially allocates non-overlapping prefixes from 44.0.0.0+."""

    def __init__(self) -> None:
        # Start at 44.0.0.0 (after ARPANET/military blocks, before multicast)
        self._next_ip = int(ipaddress.IPv4Address("44.0.0.0"))

    def allocate(self, prefix_len: int) -> str:
        """Allocate the next available /<prefix_len> block."""
        block_size = 2 ** (32 - prefix_len)
        # Align to block boundary
        if self._next_ip % block_size != 0:
            self._next_ip += block_size - (self._next_ip % block_size)
        addr = ipaddress.IPv4Address(self._next_ip)
        prefix = f"{addr}/{prefix_len}"
        self._next_ip += block_size
        # Skip reserved ranges (224.0.0.0+ multicast, 240.0.0.0+ reserved)
        if self._next_ip >= int(ipaddress.IPv4Address("224.0.0.0")):
            raise RuntimeError("Exhausted allocatable IPv4 space")
        return prefix


def generate_prefix_assignments(
    as_graph: ASGraph,
    subgraph_asns: set[int],
) -> dict[int, list[str]]:
    """Assign realistic prefix counts to each AS based on its type.

    - Stubs: 1-3 prefixes (mostly /24s)
    - Multihomed: 2-5 prefixes (/22-/24)
    - Transit (etc): 5-20 prefixes (/18-/24)
    - Input clique: 20-50 prefixes (/16-/20)

    Returns:
        dict[asn] -> list of prefix strings (CIDR)
    """
    allocator = _PrefixAllocator()
    assignments: dict[int, list[str]] = {}

    for asn in sorted(subgraph_asns):
        as_obj = as_graph.as_dict[asn]
        prefixes: list[str] = []

        if as_obj.input_clique:
            count = random.randint(20, 50)
            for _ in range(count):
                plen = random.choice([16, 17, 18, 19, 20])
                prefixes.append(allocator.allocate(plen))
        elif as_obj.transit and not as_obj.input_clique:
            count = random.randint(5, 20)
            for _ in range(count):
                plen = random.choice([18, 19, 20, 21, 22, 23, 24])
                prefixes.append(allocator.allocate(plen))
        elif as_obj.multihomed:
            count = random.randint(2, 5)
            for _ in range(count):
                plen = random.choice([22, 23, 24])
                prefixes.append(allocator.allocate(plen))
        else:
            # Stub
            count = random.randint(1, 3)
            for _ in range(count):
                prefixes.append(allocator.allocate(24))

        assignments[asn] = prefixes

    total_prefixes = sum(len(v) for v in assignments.values())
    print(f"[PREFIX] Assigned {total_prefixes} prefixes to {len(assignments)} ASes")
    return assignments


def _generate_subprefix(prefix: str) -> str:
    """Generate a more-specific subprefix from a given prefix.

    E.g., 44.0.0.0/16 -> 44.0.0.0/24 or 44.0.128.0/17
    """
    net = ipaddress.ip_network(prefix, strict=False)
    current_len = net.prefixlen
    if current_len >= 28:
        # Already very specific, just go +1
        new_len = min(current_len + 1, 32)
    else:
        # Jump to a more-specific prefix (2-8 bits more specific)
        new_len = min(current_len + random.randint(2, 8), 28)
    # Pick the first subnet of the new length
    subnets = list(net.subnets(new_prefix=new_len))
    return str(random.choice(subnets))


# ── Attack Announcement Builders ────────────────────────────────────

def _build_attack_announcements(
    attack_type: str,
    victim_asn: int,
    attacker_asn: int,
    victim_prefix: str,
    prefix_assignments: dict[int, list[str]],
) -> tuple[tuple[Announcement, ...], tuple[ROA, ...], str]:
    """Build override announcements for a given attack type.

    Returns:
        (announcements_tuple, roas_tuple, scenario_type_label)
    """
    Timestamps.set_base_timestamp()
    victim_ts = Timestamps.get_victim_timestamp()
    attacker_ts = Timestamps.get_attacker_timestamp()

    victim_ann = Announcement(
        prefix=victim_prefix,
        as_path=(victim_asn,),
        next_hop_asn=victim_asn,
        seed_asn=victim_asn,
        timestamp=victim_ts,
        recv_relationship=Relationships.ORIGIN,
    )
    victim_roa = ROA(ip_network(victim_prefix, strict=False), victim_asn)

    if attack_type == "prefix_hijack":
        attacker_ann = Announcement(
            prefix=victim_prefix,
            as_path=(attacker_asn,),
            next_hop_asn=attacker_asn,
            seed_asn=attacker_asn,
            timestamp=attacker_ts,
            recv_relationship=Relationships.ORIGIN,
        )
        anns = (victim_ann, attacker_ann)
        roas = (victim_roa,)

    elif attack_type == "subprefix_hijack":
        subprefix = _generate_subprefix(victim_prefix)
        attacker_ann = Announcement(
            prefix=subprefix,
            as_path=(attacker_asn,),
            next_hop_asn=attacker_asn,
            seed_asn=attacker_asn,
            timestamp=attacker_ts,
            recv_relationship=Relationships.ORIGIN,
        )
        anns = (victim_ann, attacker_ann)
        roas = (victim_roa,)

    elif attack_type == "bogon_injection":
        bogon_prefix = random.choice(BOGON_RANGES)
        attacker_ann = Announcement(
            prefix=bogon_prefix,
            as_path=(attacker_asn,),
            next_hop_asn=attacker_asn,
            seed_asn=attacker_asn,
            timestamp=attacker_ts,
            recv_relationship=Relationships.ORIGIN,
        )
        anns = (victim_ann, attacker_ann)
        roas = (victim_roa,)

    elif attack_type == "route_flapping":
        # Route flapping: attacker announces and withdraws victim's prefix
        attacker_ann = Announcement(
            prefix=victim_prefix,
            as_path=(attacker_asn,),
            next_hop_asn=attacker_asn,
            seed_asn=attacker_asn,
            timestamp=attacker_ts,
            recv_relationship=Relationships.ORIGIN,
        )
        anns = (victim_ann, attacker_ann)
        roas = (victim_roa,)

    else:
        raise ValueError(f"Unknown attack type: {attack_type}")

    Timestamps.reset_base_timestamp()
    return anns, roas, attack_type


# ── Timestamp Convergence Jitter ────────────────────────────────────

def apply_convergence_jitter(all_as_observations: dict[int, list[dict]]) -> None:
    """Add per-hop convergence delay to timestamps in-place.

    Per-announcement jitter based on AS path length:
        timestamp += sum(uniform(0.5, 15.0) for each hop in path)

    This models BGP MRAI timer (RFC 4271, default 30s) with jitter,
    consistent with measured convergence dynamics (Labovitz et al., 2001).
    """
    for asn, observations in all_as_observations.items():
        for obs in observations:
            path_len = obs.get("as_path_length", 1)
            jitter = sum(random.uniform(0.5, 15.0) for _ in range(path_len))
            obs["timestamp"] = int(obs["timestamp"] + jitter)
            if obs["timestamp"] > 0:
                obs["timestamp_readable"] = datetime.fromtimestamp(
                    obs["timestamp"]
                ).strftime('%Y-%m-%d %H:%M:%S')


# ── Visibility Diversity Stats ──────────────────────────────────────

def compute_visibility_stats(all_as_observations: dict[int, list[dict]]) -> dict:
    """Compute and print diversity metrics for the dataset."""
    prefixes_per_as = []
    origins_per_as = []
    labels_per_as = []

    for asn, observations in all_as_observations.items():
        unique_prefixes = set(obs["prefix"] for obs in observations)
        unique_origins = set(obs["origin_asn"] for obs in observations)
        unique_labels = set(obs["label"] for obs in observations)
        prefixes_per_as.append(len(unique_prefixes))
        origins_per_as.append(len(unique_origins))
        labels_per_as.append(len(unique_labels))

    import statistics
    stats = {
        "total_ases": len(all_as_observations),
        "prefixes_per_as": {
            "min": min(prefixes_per_as) if prefixes_per_as else 0,
            "max": max(prefixes_per_as) if prefixes_per_as else 0,
            "mean": statistics.mean(prefixes_per_as) if prefixes_per_as else 0,
            "stdev": statistics.stdev(prefixes_per_as) if len(prefixes_per_as) > 1 else 0,
        },
        "origins_per_as": {
            "min": min(origins_per_as) if origins_per_as else 0,
            "max": max(origins_per_as) if origins_per_as else 0,
            "mean": statistics.mean(origins_per_as) if origins_per_as else 0,
            "stdev": statistics.stdev(origins_per_as) if len(origins_per_as) > 1 else 0,
        },
    }

    print(f"\n[VISIBILITY] Diversity metrics:")
    print(f"    Prefixes per AS: min={stats['prefixes_per_as']['min']}, "
          f"max={stats['prefixes_per_as']['max']}, "
          f"mean={stats['prefixes_per_as']['mean']:.1f}, "
          f"stdev={stats['prefixes_per_as']['stdev']:.1f}")
    print(f"    Origins per AS:  min={stats['origins_per_as']['min']}, "
          f"max={stats['origins_per_as']['max']}, "
          f"mean={stats['origins_per_as']['mean']:.1f}, "
          f"stdev={stats['origins_per_as']['stdev']:.1f}")

    return stats


# ── Adj-RIB-In Interceptor ─────────────────────────────────────────
# In real BGP, every router's Adj-RIB-In stores ALL announcements
# received from ALL neighbors (not just the best route).  bgpy's
# recv_q is cleared after each propagation round, so we monkey-patch
# receive_ann() to capture every incoming announcement in a persistent
# side-buffer keyed by (observer_asn, prefix, neighbor_asn).
#
# This gives each node a complete view of what it heard — exactly
# like a real router's RIB — which is critical for blockchain
# consensus (every validator must be able to report what it saw).

def install_ann_interceptors(engine: SimulationEngine) -> dict:
    """Patch every AS's receive_ann to capture ALL incoming announcements.

    Returns adj_rib_in: dict[int, list[Announcement]]
        Maps ASN -> list of every announcement received (unfiltered).
    """
    adj_rib_in: dict[int, list] = defaultdict(list)

    for asn, as_obj in engine.as_graph.as_dict.items():
        original_receive = as_obj.policy.receive_ann.__func__

        def make_interceptor(orig, _asn):
            def interceptor(self, ann):
                adj_rib_in[_asn].append(ann)
                return orig(self, ann)
            return interceptor

        import types
        as_obj.policy.receive_ann = types.MethodType(
            make_interceptor(original_receive, asn), as_obj.policy
        )

    return adj_rib_in


# ── Zoo Topology Helpers (legacy) ────────────────────────────────────

def parse_gml(gml_path: Path) -> tuple[list[int], list[tuple[int, int]]]:
    """
    Parse a GML file and extract node IDs and edges.

    Returns:
        (node_ids, edges) where edges are (source_id, target_id) tuples
    """
    content = gml_path.read_text()

    # Extract node IDs
    node_ids = [int(m) for m in re.findall(r'node\s*\[\s*id\s+(\d+)', content)]

    # Extract edges
    edges = []
    for m in re.finditer(r'edge\s*\[\s*source\s+(\d+)\s*target\s+(\d+)', content):
        edges.append((int(m.group(1)), int(m.group(2))))

    return node_ids, edges


def gml_to_as_graph_info(gml_path: Path) -> ASGraphInfo:
    """
    Convert a Topology Zoo GML file to an ASGraphInfo with inferred hierarchy.

    Hierarchy inference (degree-based):
    1. Sort nodes by degree (descending)
    2. Nodes with degree >= 75th percentile -> core (PeerLinks between them)
    3. Core-to-non-core edges -> CPLink (core=provider)
    4. Non-core-to-non-core edges -> CPLink (higher degree=provider)
    5. Top ~10% by degree -> input_clique_asns
    """
    node_ids, edges = parse_gml(gml_path)

    # Offset node IDs by 1 to use as ASNs (GML IDs start at 0, avoid ASN 0)
    asn_map = {nid: nid + 1 for nid in node_ids}

    # Compute degree for each node
    degree: dict[int, int] = {nid: 0 for nid in node_ids}
    for src, tgt in edges:
        degree[src] += 1
        degree[tgt] += 1

    # Sort degrees to find percentile thresholds
    degrees_sorted = sorted(degree.values())
    n = len(degrees_sorted)
    max_degree = max(degree.values())

    # Core threshold: 75th percentile, but adjust for flat topologies
    core_threshold = degrees_sorted[int(n * 0.75)]
    core_nodes = {nid for nid, d in degree.items() if d >= core_threshold}

    # If too many nodes are core (flat topology), increase threshold
    while len(core_nodes) > n * 0.50 and core_threshold < max_degree:
        core_threshold += 1
        core_nodes = {nid for nid, d in degree.items() if d >= core_threshold}

    # Fallback: if still > 50% or < 2, pick top 25% by degree
    if len(core_nodes) > n * 0.50 or len(core_nodes) < 2:
        sorted_by_degree = sorted(degree, key=lambda x: (-degree[x], x))
        top_n = max(2, n // 4)
        core_nodes = set(sorted_by_degree[:top_n])

    # Input clique: top ~10% by degree, with same flat-topology guard
    clique_threshold = degrees_sorted[int(n * 0.90)]
    clique_nids = {nid for nid, d in degree.items() if d >= clique_threshold}

    while len(clique_nids) > n * 0.20 and clique_threshold < max_degree:
        clique_threshold += 1
        clique_nids = {nid for nid, d in degree.items() if d >= clique_threshold}

    if len(clique_nids) > n * 0.20 or len(clique_nids) < 2:
        sorted_by_degree = sorted(degree, key=lambda x: (-degree[x], x))
        top_n = max(2, n // 10)
        clique_nids = set(sorted_by_degree[:top_n])

    input_clique = {asn_map[nid] for nid in clique_nids}

    # Classify edges into CPLinks and PeerLinks
    cp_links: set[CPLink] = set()
    peer_links: set[PeerLink] = set()

    for src, tgt in edges:
        src_asn, tgt_asn = asn_map[src], asn_map[tgt]

        if src in core_nodes and tgt in core_nodes:
            # Both core -> PeerLink
            peer_links.add(PeerLink(src_asn, tgt_asn))
        elif src in core_nodes:
            # Core=provider, non-core=customer
            cp_links.add(CPLink(customer_asn=tgt_asn, provider_asn=src_asn))
        elif tgt in core_nodes:
            # Core=provider, non-core=customer
            cp_links.add(CPLink(customer_asn=src_asn, provider_asn=tgt_asn))
        else:
            # Both non-core: higher degree is provider
            if degree[src] > degree[tgt]:
                cp_links.add(CPLink(customer_asn=tgt_asn, provider_asn=src_asn))
            elif degree[tgt] > degree[src]:
                cp_links.add(CPLink(customer_asn=src_asn, provider_asn=tgt_asn))
            else:
                # Equal degree: lower ASN is provider (deterministic tiebreak)
                if src_asn < tgt_asn:
                    cp_links.add(CPLink(customer_asn=tgt_asn, provider_asn=src_asn))
                else:
                    cp_links.add(CPLink(customer_asn=src_asn, provider_asn=tgt_asn))

    # Ensure input clique is fully connected (add synthetic PeerLinks).
    # In sparse/tree-like topologies, core nodes may not share GML edges.
    # Without top-level peering, announcements can't cross subtrees.
    existing_link_pairs = {frozenset(link.asns) for link in cp_links | peer_links}
    clique_list = sorted(input_clique)
    synthetic_peers = 0
    for i in range(len(clique_list)):
        for j in range(i + 1, len(clique_list)):
            pair = frozenset((clique_list[i], clique_list[j]))
            if pair not in existing_link_pairs:
                peer_links.add(PeerLink(clique_list[i], clique_list[j]))
                existing_link_pairs.add(pair)
                synthetic_peers += 1

    print(f"    Topology: {gml_path.stem}")
    print(f"    Nodes: {len(node_ids)}, Edges: {len(edges)}")
    print(f"    Core nodes (>= 75th pctl degree): {len(core_nodes)}")
    print(f"    Input clique (top ~10%): {len(input_clique)}")
    print(f"    PeerLinks: {len(peer_links)} ({synthetic_peers} synthetic), CPLinks: {len(cp_links)}")

    return ASGraphInfo(
        customer_provider_links=frozenset(cp_links),
        peer_links=frozenset(peer_links),
        input_clique_asns=frozenset(input_clique),
    )


def compute_rpki_adopters(
    gml_path: Path,
    adoption_rate: float = 0.37,
) -> frozenset[int]:
    """
    Compute a fixed set of RPKI-adopting ASNs based on node degree.

    Higher-degree (core) nodes adopt first, matching the real-world observation
    that large transit providers were early RPKI adopters (RoVista, Li et al.,
    IMC 2023).

    Args:
        gml_path: Path to the Topology Zoo GML file.
        adoption_rate: Fraction of nodes that adopt RPKI (default 0.37 = 37%).

    Returns:
        Frozen set of 1-indexed ASNs that are RPKI adopters.
    """
    node_ids, edges = parse_gml(gml_path)

    # Compute degree for each node (0-indexed GML IDs)
    degree: dict[int, int] = {nid: 0 for nid in node_ids}
    for src, tgt in edges:
        degree[src] += 1
        degree[tgt] += 1

    # Sort by degree descending; tiebreak by lower ASN (= lower GML ID + 1) first
    sorted_nodes = sorted(node_ids, key=lambda nid: (-degree[nid], nid))

    # Select top ceil(n * rate) nodes
    k = math.ceil(len(sorted_nodes) * adoption_rate)
    adopters_gml = sorted_nodes[:k]

    # Convert to 1-indexed ASNs (same offset as gml_to_as_graph_info)
    return frozenset(nid + 1 for nid in adopters_gml)


def announcement_to_dict(
    ann: Announcement,
    attacker_asns: FrozenSet[int],
    victim_asns: FrozenSet[int],
    scenario_type: str,
) -> Dict:
    """Convert announcement to labeled dictionary"""
    origin = ann.origin

    # Determine the label based on scenario type and origin
    if origin in attacker_asns:
        if scenario_type == "prefix_hijack":
            label = "PREFIX_HIJACK"
        elif scenario_type == "subprefix_hijack":
            label = "SUBPREFIX_HIJACK"
        elif scenario_type == "bogon_injection":
            label = "BOGON_INJECTION"
        elif scenario_type == "route_flapping":
            label = "ROUTE_FLAPPING"
        else:
            label = "ATTACK"
        is_attack = True
        origin_type = "ATTACKER"
    elif origin in victim_asns:
        label = "LEGITIMATE"
        is_attack = False
        origin_type = "VICTIM"
    else:
        label = "LEGITIMATE"
        is_attack = False
        origin_type = "TRANSIT"

    communities = _generate_communities(ann, ann.recv_relationship)

    bgp_update = {
        "type": "UPDATE",
        "withdrawn_routes": [],
        "path_attributes": {
            "ORIGIN": "IGP",
            "AS_PATH": list(ann.as_path),
            "NEXT_HOP": ann.next_hop_asn,
            "LOCAL_PREF": 100,
            "MED": 0,
            "COMMUNITIES": communities,
        },
        "nlri": [ann.prefix],
    }

    return {
        "prefix": ann.prefix,
        "origin_asn": origin,
        "as_path": list(ann.as_path),
        "as_path_length": len(ann.as_path),
        "next_hop_asn": ann.next_hop_asn,
        "timestamp": ann.timestamp,
        "timestamp_readable": datetime.fromtimestamp(ann.timestamp).strftime('%Y-%m-%d %H:%M:%S') if ann.timestamp > 0 else "N/A",
        "recv_relationship": ann.recv_relationship.name if hasattr(ann.recv_relationship, 'name') else str(ann.recv_relationship),
        "origin_type": origin_type,
        "label": label,
        "is_attack": is_attack,
        "bgp_update": bgp_update,
        "communities": communities,
        "is_withdrawal": False,
    }


def extract_all_node_observations(
    engine: SimulationEngine,
    rpki_asns: FrozenSet[int],
    attacker_asns: FrozenSet[int],
    victim_asns: FrozenSet[int],
    scenario_type: str,
    sample_size: Optional[int] = None,
    adj_rib_in: Optional[dict] = None,
) -> tuple[Dict[int, List[Dict]], set, set]:
    """
    Extract announcements heard by each AS.

    Uses two data sources (mirroring real BGP routers):
      1. adj_rib_in  — ALL announcements received from ALL neighbors
                        (captured by our interceptor during propagation).
                        These are raw, unprocessed announcements.
      2. local_rib   — The BEST route per prefix after Gao-Rexford
                        selection (like the FIB).

    Each observation is tagged with:
      - "is_best": True if this announcement was the one selected
                   into the Local RIB (i.e. the preferred/FIB route).
      - "is_best": False if it was received but a better route was
                   chosen (still in Adj-RIB-In, not in FIB).

    This distinction is critical for blockchain consensus: validators
    should know EVERYTHING a node heard, not just the route it picked.

    Returns:
        (observations_dict, sampled_rpki_asns, sampled_non_rpki_asns)
    """
    observations = {}
    all_asns = set(engine.as_graph.as_dict.keys())
    non_rpki_asns = all_asns - rpki_asns

    # Sample nodes if requested
    if sample_size and sample_size < len(all_asns):
        rpki_sample_size = min(sample_size // 2, len(rpki_asns))
        non_rpki_sample_size = min(sample_size - rpki_sample_size, len(non_rpki_asns))
        sampled_rpki = set(random.sample(list(rpki_asns), rpki_sample_size))
        sampled_non_rpki = set(random.sample(list(non_rpki_asns), non_rpki_sample_size))
        sampled_asns = sampled_rpki | sampled_non_rpki
    else:
        sampled_rpki = rpki_asns
        sampled_non_rpki = non_rpki_asns
        sampled_asns = all_asns

    for asn in sampled_asns:
        if asn not in engine.as_graph.as_dict:
            continue

        as_obj = engine.as_graph.as_dict[asn]
        node_observations = []

        # Build a set of (prefix, origin) pairs that are in the local_rib
        # (i.e. the "best" selected route = what goes into FIB)
        best_routes = set()
        for prefix, ann in as_obj.policy.local_rib.items():
            if ann is not None:
                best_routes.add((ann.prefix, ann.origin))

        # Source 1: Adj-RIB-In — every announcement this node received
        if adj_rib_in and asn in adj_rib_in:
            seen = set()  # deduplicate (prefix, origin, neighbor)
            for ann in adj_rib_in[asn]:
                # The intercepted ann has the SENDER's as_path (not yet
                # prepended with our ASN). The sender is ann.as_path[0].
                sender_asn = ann.as_path[0] if ann.as_path else None
                dedup_key = (ann.prefix, ann.origin, sender_asn)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                ann_dict = announcement_to_dict(
                    ann, attacker_asns, victim_asns, scenario_type
                )
                # Override as_path to include this node (as it would in RIB)
                ann_dict["as_path"] = [asn] + list(ann.as_path)
                ann_dict["as_path_length"] = len(ann_dict["as_path"])
                ann_dict["observed_by_asn"] = asn
                ann_dict["observer_is_rpki"] = asn in rpki_asns
                ann_dict["hop_distance"] = 0
                ann_dict["relayed_by_asn"] = None
                ann_dict["is_best"] = (ann.prefix, ann.origin) in best_routes
                node_observations.append(ann_dict)

        # Source 2: Seeded announcements (attacker/victim seeds go directly
        # into local_rib, NOT through receive_ann, so they won't be in
        # adj_rib_in). Add them from local_rib.
        for prefix, ann in as_obj.policy.local_rib.items():
            if ann is not None and ann.seed_asn == asn:
                ann_dict = announcement_to_dict(
                    ann, attacker_asns, victim_asns, scenario_type
                )
                ann_dict["observed_by_asn"] = asn
                ann_dict["observer_is_rpki"] = asn in rpki_asns
                ann_dict["hop_distance"] = 0
                ann_dict["relayed_by_asn"] = None
                ann_dict["is_best"] = True
                node_observations.append(ann_dict)

        # Fallback: if no adj_rib_in interceptor, use local_rib
        if not adj_rib_in:
            for prefix, ann in as_obj.policy.local_rib.items():
                if ann is not None:
                    ann_dict = announcement_to_dict(
                        ann, attacker_asns, victim_asns, scenario_type
                    )
                    ann_dict["observed_by_asn"] = asn
                    ann_dict["observer_is_rpki"] = asn in rpki_asns
                    ann_dict["hop_distance"] = 0
                    ann_dict["relayed_by_asn"] = None
                    ann_dict["is_best"] = True
                    node_observations.append(ann_dict)

        if node_observations:
            observations[asn] = node_observations

    # --- Relay pass: nodes with no observations at all ---
    # In sparse topologies, some nodes may not receive ANY announcement
    # (BGP propagation didn't reach them). For blockchain consensus,
    # these nodes relay what their nearest neighbor heard (hop 1-2).
    empty_asns = [asn for asn in sampled_asns
                  if asn in engine.as_graph.as_dict and asn not in observations]
    still_empty = list(empty_asns)
    for hop in (1, 2):
        next_empty = []
        for asn in still_empty:
            if asn in observations:
                continue
            as_obj = engine.as_graph.as_dict[asn]
            relayed = []
            seen_prefixes = set()

            sources = as_obj.neighbors if hop == 1 else [
                n2 for n1 in as_obj.neighbors
                for n2 in n1.neighbors if n2.asn != asn
            ]
            for neighbor in sources:
                for prefix, ann in neighbor.policy.local_rib.items():
                    if ann is not None and prefix not in seen_prefixes:
                        seen_prefixes.add(prefix)
                        ann_dict = announcement_to_dict(
                            ann, attacker_asns, victim_asns, scenario_type
                        )
                        ann_dict["observed_by_asn"] = asn
                        ann_dict["observer_is_rpki"] = asn in rpki_asns
                        ann_dict["hop_distance"] = hop
                        ann_dict["relayed_by_asn"] = neighbor.asn
                        ann_dict["is_best"] = False
                        relayed.append(ann_dict)

            if relayed:
                observations[asn] = relayed
            else:
                next_empty.append(asn)
        still_empty = next_empty

    return observations, sampled_rpki, sampled_non_rpki


def run_scenario_and_extract(
    scenario_cls,
    scenario_type: str,
    num_nodes: int,
    percent_adoption: float = 0.37,
    as_graph_info: Optional[ASGraphInfo] = None,
    fixed_rpki_asns: Optional[FrozenSet[int]] = None,
    override_announcements: Optional[tuple] = None,
    override_roas: Optional[tuple] = None,
    override_victim_asns: Optional[FrozenSet[int]] = None,
    override_attacker_asns: Optional[FrozenSet[int]] = None,
) -> tuple:
    """
    Run a scenario and extract observations from all nodes.

    If override_announcements/roas/victim_asns/attacker_asns are provided,
    they are passed through ScenarioConfig to bypass default scenario logic.
    """
    print(f"\n  Running {scenario_type.upper()} scenario")

    Timestamps.set_base_timestamp()
    base_time = Timestamps.get_base_timestamp()

    if as_graph_info is not None:
        as_graph = ASGraph(as_graph_info)
    else:
        as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)

    # Build ScenarioConfig with overrides
    config_kwargs: dict = {
        "ScenarioCls": scenario_cls,
        "AdoptPolicyCls": BGP,
        "BasePolicyCls": BGP,
    }
    if override_announcements is not None:
        config_kwargs["override_announcements"] = override_announcements
    if override_roas is not None:
        config_kwargs["override_roas"] = override_roas
    if override_victim_asns is not None:
        config_kwargs["override_victim_asns"] = override_victim_asns
        config_kwargs["num_victims"] = len(override_victim_asns)
    if override_attacker_asns is not None:
        config_kwargs["override_attacker_asns"] = override_attacker_asns
        config_kwargs["num_attackers"] = len(override_attacker_asns)

    config = ScenarioConfig(**config_kwargs)

    scenario = config.ScenarioCls(
        scenario_config=config,
        percent_adoption=percent_adoption,
        engine=engine,
    )

    all_asns = set(engine.as_graph.as_dict.keys())
    if fixed_rpki_asns is not None:
        rpki_asns = fixed_rpki_asns & all_asns
        non_rpki_asns = all_asns - rpki_asns
    else:
        rpki_asns = scenario.adopting_asns
        non_rpki_asns = all_asns - rpki_asns

    print(f"    Victim ASes: {sorted(scenario.victim_asns)}")
    print(f"    Attacker ASes: {sorted(scenario.attacker_asns)}")

    # For fixed topologies, export ALL nodes
    effective_sample = None if as_graph_info is not None else num_nodes

    engine.setup(scenario)
    adj_rib_in = install_ann_interceptors(engine)

    num_rounds = max(3, getattr(scenario, 'propagation_rounds', 1) or scenario.min_propagation_rounds)
    for round_num in range(num_rounds):
        engine.run(propagation_round=round_num, scenario=scenario)

    observations, sampled_rpki, sampled_non_rpki = extract_all_node_observations(
        engine=engine,
        rpki_asns=rpki_asns,
        attacker_asns=scenario.attacker_asns,
        victim_asns=scenario.victim_asns,
        scenario_type=scenario_type,
        sample_size=effective_sample,
        adj_rib_in=adj_rib_in,
    )

    total_anns = sum(len(anns) for anns in observations.values())
    attack_anns = sum(
        sum(1 for ann in anns if ann['is_attack'])
        for anns in observations.values()
    )
    print(f"    Observations from {len(observations)} nodes: "
          f"{total_anns} total, {attack_anns} attack")

    metadata = {
        "scenario_type": scenario_type,
        "scenario_class": scenario_cls.__name__,
        "base_timestamp": base_time,
        "base_time_readable": datetime.fromtimestamp(base_time).strftime('%Y-%m-%d %H:%M:%S'),
        "victim_asns": sorted(scenario.victim_asns),
        "attacker_asns": sorted(scenario.attacker_asns),
        "total_ases": len(engine.as_graph.as_dict),
        "rpki_adoption_rate": percent_adoption,
        "total_rpki_nodes": len(rpki_asns),
        "total_non_rpki_nodes": len(non_rpki_asns),
        "sampled_rpki_nodes": len(sampled_rpki),
        "sampled_non_rpki_nodes": len(sampled_non_rpki),
        "total_announcements": total_anns,
        "attack_announcements": attack_anns,
        "legitimate_announcements": total_anns - attack_anns,
        "propagation_rounds": num_rounds,
    }

    Timestamps.reset_base_timestamp()

    return observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata


def generate_dataset(
    num_nodes: int,
    output_dir: str = "dataset",
    percent_adoption: float = 0.37,
    num_legitimate_scenarios: int = 60,
    topology: Optional[str] = None,
    seed_asn: Optional[int] = None,
    attacks_per_type: int = 5,
    seed: Optional[int] = None,
    small: bool = False,
):
    """
    Generate trace-driven dataset with individual AS observation files.

    Args:
        num_nodes: Number of nodes for CAIDA subgraph (ignored for Zoo topologies).
        output_dir: Output directory path.
        percent_adoption: RPKI adoption rate (only used for Zoo fallback).
        num_legitimate_scenarios: Number of legitimate warm-up scenarios.
        topology: 'caida' (default), 'ASN', 'Vlt', or 'Tiscali'.
        seed_asn: Optional seed ASN for CAIDA subgraph (ignored, kept for compat).
        attacks_per_type: Number of attack instances per attack type (default: 5).
        seed: Random seed for reproducibility.
        small: Use small topology mode (top-down walk, 10-25 nodes).
    """
    # Set random seed if provided
    if seed is not None:
        random.seed(seed)
        print(f"[SEED] Random seed set to {seed}")

    # Track whether we're using CAIDA subgraph mode (for metadata)
    is_caida_subgraph = False
    is_small_mode = small and num_nodes <= 25
    full_graph_ref = None  # Keep full graph reference for prefix assignment
    topology_data = None  # For small mode topology graph

    # Resolve topology
    as_graph_info = None
    fixed_rpki_asns = None
    prefix_assignments: dict[int, list[str]] = {}
    subgraph_asns: set[int] = set()

    if topology and topology in ZOO_TOPOLOGIES:
        # ── Zoo Topology Mode (legacy) ──
        gml_rel = ZOO_TOPOLOGIES[topology]
        gml_path = TOPOLOGY_DIR / gml_rel
        if not gml_path.exists():
            raise FileNotFoundError(f"GML file not found: {gml_path}")

        print("=" * 60)
        print(f"BGPSentry Dataset Generator (Topology Zoo: {topology})")
        print(f"GML file: {gml_path}")
        print(f"NOTE: Zoo topologies use synthetic ASNs and degree-based RPKI heuristic.")
        print(f"      For real ASNs and real RPKI data, use --topology caida")
        print("=" * 60)

        print(f"\nParsing GML and inferring hierarchy...")
        as_graph_info = gml_to_as_graph_info(gml_path)
        total_as_count = len(as_graph_info.asns)

        # Compute RPKI adopters ONCE — same set for every scenario
        fixed_rpki_asns = compute_rpki_adopters(gml_path, percent_adoption)
        print(f"\n    RPKI adoption (degree heuristic): {len(fixed_rpki_asns)}/{total_as_count} "
              f"({len(fixed_rpki_asns)/total_as_count*100:.1f}%) — fixed across all scenarios")

        # Folder name: {topology}_{node_count}
        folder_name = f"{topology}_{total_as_count}"

    elif topology is None or topology == "caida":
        # ── CAIDA Subgraph Mode (recommended, trace-driven) ──
        is_caida_subgraph = True

        if is_small_mode:
            # Override defaults for small mode
            if num_legitimate_scenarios == 60:
                num_legitimate_scenarios = 10
            if attacks_per_type == 5:
                attacks_per_type = 2

        sampling_method = "top-down hierarchical walk" if is_small_mode else "stratified hierarchical sampling"

        print("=" * 60)
        print(f"BGPSentry Dataset Generator (CAIDA Subgraph, Trace-Driven)")
        if is_small_mode:
            print(f"SMALL MODE: Extracting {num_nodes}-node subgraph via {sampling_method}")
        else:
            print(f"Extracting {num_nodes}-node subgraph via {sampling_method}")
        print(f"RPKI data: Real-world ROV deployment from rov-collector (6 sources)")
        print(f"Attacks per type: {attacks_per_type}")
        print(f"Legitimate scenarios: {num_legitimate_scenarios}")
        print("=" * 60)

        # Step 1: Extract connected subgraph
        if is_small_mode:
            as_graph_info, subgraph_asns, full_graph_ref = extract_small_caida_subgraph(
                max_size=num_nodes,
                seed_asn=seed_asn,
            )
        else:
            as_graph_info, subgraph_asns, full_graph_ref = extract_caida_subgraph(
                max_size=num_nodes,
                seed_asn=seed_asn,
            )
        total_as_count = len(subgraph_asns)

        # Step 2: Get real RPKI data from rov-collector
        fixed_rpki_asns = get_rpki_asns_from_rov_collector(subgraph_asns)

        # Ensure at least 1 RPKI and 1 non-RPKI AS for small mode
        if is_small_mode and len(fixed_rpki_asns) == 0:
            # Force-add a clique AS as RPKI (Tier-1s are typically RPKI)
            fallback_rpki = next(iter(as_graph_info.input_clique_asns), None)
            if fallback_rpki:
                fixed_rpki_asns = frozenset({fallback_rpki})
                print(f"[RPKI] Forced AS{fallback_rpki} as RPKI (small mode needs >= 1)")
        if is_small_mode and len(fixed_rpki_asns) >= len(subgraph_asns):
            # Ensure at least 1 non-RPKI
            to_remove = next(
                (asn for asn in subgraph_asns if asn not in as_graph_info.input_clique_asns),
                None,
            )
            if to_remove:
                fixed_rpki_asns = frozenset(fixed_rpki_asns - {to_remove})
                print(f"[RPKI] Forced AS{to_remove} as non-RPKI (small mode needs >= 1)")

        # Step 3: Build ASGraph for prefix assignment
        if is_small_mode:
            print(f"\n[PREFIX-SMALL] Generating reduced prefix assignments...")
            temp_graph = ASGraph(as_graph_info)
            prefix_assignments = generate_small_prefix_assignments(temp_graph, subgraph_asns)
        else:
            print(f"\n[PREFIX] Generating dynamic prefix assignments...")
            temp_graph = ASGraph(as_graph_info)
            prefix_assignments = generate_prefix_assignments(temp_graph, subgraph_asns)
        del temp_graph

        # Folder name: caida_{node_count}
        folder_name = f"caida_{total_as_count}"

    else:
        raise ValueError(
            f"Unknown topology '{topology}'. "
            f"Choose from: caida, {', '.join(ZOO_TOPOLOGIES)}"
        )

    # Create folder structure
    base_path = Path(output_dir) / folder_name
    observations_path = base_path / "observations"
    ground_truth_path = base_path / "ground_truth"

    # Clean and create directories
    if base_path.exists():
        shutil.rmtree(base_path)

    base_path.mkdir(parents=True, exist_ok=True)
    observations_path.mkdir(exist_ok=True)
    ground_truth_path.mkdir(exist_ok=True)

    print(f"\nDataset folder: {base_path}")

    # Generate topology graph for small mode
    if is_small_mode and is_caida_subgraph and fixed_rpki_asns is not None:
        topology_data = generate_topology_graph(
            as_graph_info=as_graph_info,
            subgraph_asns=subgraph_asns,
            rpki_asns=fixed_rpki_asns,
            full_graph=full_graph_ref,
            output_dir=base_path,
        )

    # Free full graph now (after topology graph is generated)
    if full_graph_ref is not None:
        del full_graph_ref
        full_graph_ref = None

    # Collect all observations per AS
    all_as_observations: dict[int, list] = {}
    scenario_metadata = {}

    # Pre-compute classification
    if fixed_rpki_asns is not None:
        all_rpki_asns = set(fixed_rpki_asns)
        all_non_rpki_asns = set(as_graph_info.asns) - all_rpki_asns
    else:
        all_rpki_asns = set()
        all_non_rpki_asns = set()

    # Helper to accumulate observations
    def _accumulate(observations: dict, sampled_rpki=None, sampled_non_rpki=None):
        for asn, anns in observations.items():
            if asn not in all_as_observations:
                all_as_observations[asn] = []
            all_as_observations[asn].extend(anns)
        if fixed_rpki_asns is None and sampled_rpki is not None:
            all_rpki_asns.update(sampled_rpki)
            all_non_rpki_asns.update(sampled_non_rpki)

    # Identify candidate victim/attacker ASNs for CAIDA mode
    if is_caida_subgraph and prefix_assignments:
        # Candidates: ASes with prefixes assigned
        candidate_asns = sorted(asn for asn in prefix_assignments if prefix_assignments[asn])
    else:
        candidate_asns = []

    # ── PHASE 1: LEGITIMATE WARM-UP ────────────────────────────
    print(f"\n{'='*60}")
    print(f"PHASE 1: LEGITIMATE WARM-UP ({num_legitimate_scenarios} scenarios)")
    print(f"Establishing baseline routes before attack injection...")
    print(f"{'='*60}")

    for i in range(num_legitimate_scenarios):
        print(f"\n--- Legitimate scenario {i+1}/{num_legitimate_scenarios} ---")

        if is_caida_subgraph and prefix_assignments:
            # Pick 5-10 victim ASes with their real prefixes
            n_victims = random.randint(5, min(10, len(candidate_asns)))
            victim_asns_list = random.sample(candidate_asns, n_victims)

            # Build victim announcements from prefix assignments
            Timestamps.set_base_timestamp()
            legit_anns = []
            legit_roas = []
            for vasn in victim_asns_list:
                for pfx in prefix_assignments[vasn]:
                    legit_anns.append(Announcement(
                        prefix=pfx,
                        as_path=(vasn,),
                        next_hop_asn=vasn,
                        seed_asn=vasn,
                        timestamp=Timestamps.get_victim_timestamp(),
                        recv_relationship=Relationships.ORIGIN,
                    ))
                    legit_roas.append(ROA(ip_network(pfx, strict=False), vasn))
            Timestamps.reset_base_timestamp()

            observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
                scenario_cls=VictimsPrefix,
                scenario_type="legitimate",
                num_nodes=num_nodes,
                percent_adoption=percent_adoption,
                as_graph_info=as_graph_info,
                fixed_rpki_asns=fixed_rpki_asns,
                override_announcements=tuple(legit_anns),
                override_roas=tuple(legit_roas),
                override_victim_asns=frozenset(victim_asns_list),
                override_attacker_asns=frozenset(),
            )
        else:
            observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
                scenario_cls=VictimsPrefix,
                scenario_type="legitimate",
                num_nodes=num_nodes,
                percent_adoption=percent_adoption,
                as_graph_info=as_graph_info,
                fixed_rpki_asns=fixed_rpki_asns,
            )

        _accumulate(observations, sampled_rpki, sampled_non_rpki)

    # ── PHASE 2: ATTACK INJECTION ─────────────────────────────
    attack_types = [
        (PrefixHijack, "prefix_hijack"),
        (SubprefixHijack, "subprefix_hijack"),
        (BogonInjection, "bogon_injection"),
        (RouteFlapping, "route_flapping"),
    ]

    total_attack_rounds = len(attack_types) * attacks_per_type
    print(f"\n{'='*60}")
    print(f"PHASE 2: ATTACK INJECTION ({len(attack_types)} types x {attacks_per_type} each = {total_attack_rounds} scenarios)")
    print(f"{'='*60}")

    for scenario_cls, attack_type in attack_types:
        for attack_round in range(attacks_per_type):
            print(f"\n--- {attack_type} round {attack_round+1}/{attacks_per_type} ---")

            if is_caida_subgraph and prefix_assignments:
                # Pick a random victim and attacker (different ASes)
                victim_asn = random.choice(candidate_asns)
                attacker_candidates = [a for a in candidate_asns if a != victim_asn]
                if not attacker_candidates:
                    attacker_candidates = candidate_asns
                attacker_asn = random.choice(attacker_candidates)

                # For small topologies, pick 2-3 victim prefixes per round
                if is_small_mode:
                    num_victim_prefixes = min(
                        random.randint(2, 3),
                        len(prefix_assignments[victim_asn]),
                    )
                    victim_prefixes = random.sample(
                        prefix_assignments[victim_asn], num_victim_prefixes
                    )
                else:
                    victim_prefixes = [random.choice(prefix_assignments[victim_asn])]

                # Build attack announcements for each victim prefix
                all_anns: list[Announcement] = []
                all_roas: list[ROA] = []
                for victim_prefix in victim_prefixes:
                    anns, roas, _ = _build_attack_announcements(
                        attack_type=attack_type,
                        victim_asn=victim_asn,
                        attacker_asn=attacker_asn,
                        victim_prefix=victim_prefix,
                        prefix_assignments=prefix_assignments,
                    )
                    all_anns.extend(anns)
                    all_roas.extend(roas)

                observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
                    scenario_cls=scenario_cls,
                    scenario_type=attack_type,
                    num_nodes=num_nodes,
                    percent_adoption=percent_adoption,
                    as_graph_info=as_graph_info,
                    fixed_rpki_asns=fixed_rpki_asns,
                    override_announcements=tuple(all_anns),
                    override_roas=tuple(all_roas),
                    override_victim_asns=frozenset({victim_asn}),
                    override_attacker_asns=frozenset({attacker_asn}),
                )
            else:
                # Legacy: let bgpy pick victim/attacker randomly
                observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
                    scenario_cls=scenario_cls,
                    scenario_type=attack_type,
                    num_nodes=num_nodes,
                    percent_adoption=percent_adoption,
                    as_graph_info=as_graph_info,
                    fixed_rpki_asns=fixed_rpki_asns,
                )

            _accumulate(observations, sampled_rpki, sampled_non_rpki)
            scenario_metadata[f"{attack_type}_{attack_round}"] = metadata

    # ── PHASE 3: POST-PROCESSING ──────────────────────────────
    print(f"\n{'='*60}")
    print(f"PHASE 3: POST-PROCESSING")
    print(f"{'='*60}")

    # Apply convergence jitter
    print(f"\n[JITTER] Applying per-hop convergence jitter...")
    apply_convergence_jitter(all_as_observations)

    # Compute visibility stats
    visibility_stats = compute_visibility_stats(all_as_observations)

    # Save individual AS files
    print(f"\n[6] Saving individual AS observation files...")
    total_anns = 0
    total_attacks = 0
    attack_counts = {"PREFIX_HIJACK": 0, "SUBPREFIX_HIJACK": 0, "BOGON_INJECTION": 0, "ROUTE_FLAPPING": 0, "LEGITIMATE": 0}

    for asn, anns in all_as_observations.items():
        is_rpki = asn in all_rpki_asns

        # Count statistics
        total_anns += len(anns)
        for ann in anns:
            if ann['is_attack']:
                total_attacks += 1
            attack_counts[ann['label']] = attack_counts.get(ann['label'], 0) + 1

        # Create AS file
        best_obs = [a for a in anns if a.get('is_best', True)]
        non_best_obs = [a for a in anns if not a.get('is_best', True)]
        as_data = {
            "asn": asn,
            "is_rpki_node": is_rpki,
            "total_observations": len(anns),
            "best_route_observations": len(best_obs),
            "alternative_route_observations": len(non_best_obs),
            "attack_observations": sum(1 for a in anns if a['is_attack']),
            "legitimate_observations": sum(1 for a in anns if not a['is_attack']),
            "observations": anns
        }

        as_file = observations_path / f"AS{asn}.json"
        with open(as_file, 'w') as f:
            json.dump(as_data, f, indent=2)

    print(f"    Saved {len(all_as_observations)} individual AS files")

    # Save AS classification
    print(f"\n[7] Saving AS classification...")
    as_classification = {
        "description": "Classification of ASes as RPKI or non-RPKI",
        "total_ases": len(all_as_observations),
        "rpki_count": len(all_rpki_asns),
        "non_rpki_count": len(all_non_rpki_asns),
        "rpki_asns": sorted(list(all_rpki_asns)),
        "non_rpki_asns": sorted(list(all_non_rpki_asns)),
        "classification": {
            str(asn): "RPKI" if asn in all_rpki_asns else "NON_RPKI"
            for asn in sorted(all_as_observations.keys())
        }
    }

    # Add CAIDA-specific metadata for real RPKI data
    if is_caida_subgraph:
        as_classification["rpki_source"] = (
            "rov-collector (RoVista, APNIC, TMA, FRIENDS, IsBGPSafeYet, rpki.net)"
        )
        as_classification["rpki_role"] = {
            str(asn): "blockchain_validator" if asn in all_rpki_asns else "observer"
            for asn in sorted(all_as_observations.keys())
        }
        as_classification["topology_source"] = "CAIDA AS Relationships Dataset"
        if is_small_mode:
            as_classification["subgraph_method"] = "Top-down hierarchical walk (small mode, 2-3 Tier-1 ASes)"
        else:
            as_classification["subgraph_method"] = "Stratified hierarchical sampling (preserves tier ratios)"
        as_classification["visibility_stats"] = visibility_stats
    else:
        as_classification["rpki_source"] = (
            f"Degree-based heuristic ({percent_adoption*100:.0f}% adoption rate)"
        )
        as_classification["topology_source"] = f"Internet Topology Zoo ({topology})"

    with open(base_path / "as_classification.json", 'w') as f:
        json.dump(as_classification, f, indent=2)

    # Save ground truth
    print(f"\n[8] Saving ground truth...")
    all_attacks = []
    for asn, anns in all_as_observations.items():
        for ann in anns:
            if ann['is_attack']:
                all_attacks.append(ann)

    all_attacks.sort(key=lambda x: x['timestamp'])

    # CSV format
    with open(ground_truth_path / "ground_truth.csv", 'w') as f:
        f.write("observer_asn,observer_is_rpki,timestamp,attack_type,attacker_asn,prefix,as_path_length\n")
        for att in all_attacks:
            f.write(f"{att['observed_by_asn']},{att['observer_is_rpki']},{att['timestamp']},{att['label']},{att['origin_asn']},{att['prefix']},{att['as_path_length']}\n")

    # JSON format
    ground_truth_data = {
        "description": "Ground truth labels for all attack announcements",
        "total_attacks": len(all_attacks),
        "attack_types": {k: v for k, v in attack_counts.items() if k != "LEGITIMATE"},
        "attacks": all_attacks
    }

    with open(ground_truth_path / "ground_truth.json", 'w') as f:
        json.dump(ground_truth_data, f, indent=2)

    # Save AS classification in ground truth folder too
    with open(ground_truth_path / "as_classification.json", 'w') as f:
        json.dump(as_classification, f, indent=2)

    print(f"    Saved {len(all_attacks)} attacks to ground_truth folder")

    # Generate README
    if is_caida_subgraph:
        readme_content = _generate_caida_readme(
            num_nodes, total_as_count, folder_name,
            all_as_observations, all_rpki_asns, all_non_rpki_asns,
            total_anns, total_attacks, attack_counts,
            attacks_per_type=attacks_per_type,
            visibility_stats=visibility_stats,
            topology_data=topology_data,
        )
    elif topology and topology in ZOO_TOPOLOGIES:
        readme_content = _generate_zoo_readme(
            topology, total_as_count, folder_name,
            all_as_observations, all_rpki_asns, all_non_rpki_asns,
            total_anns, total_attacks, attack_counts,
            percent_adoption,
        )
    else:
        readme_content = _generate_caida_readme(
            num_nodes, total_as_count, folder_name,
            all_as_observations, all_rpki_asns, all_non_rpki_asns,
            total_anns, total_attacks, attack_counts,
            attacks_per_type=attacks_per_type,
            visibility_stats=visibility_stats,
            topology_data=topology_data,
        )

    with open(base_path / "README.md", 'w') as f:
        f.write(readme_content)

    # Compute coverage stats
    total_best = sum(
        sum(1 for a in anns if a.get('is_best', True))
        for anns in all_as_observations.values()
    )
    total_alt = sum(
        sum(1 for a in anns if not a.get('is_best', True))
        for anns in all_as_observations.values()
    )

    print(f"\n{'='*60}")
    print(f"Dataset Statistics")
    print(f"{'='*60}")
    print(f"Total ASes: {len(all_as_observations)}")
    print(f"  - RPKI: {len(all_rpki_asns)}")
    print(f"  - Non-RPKI: {len(all_non_rpki_asns)}")
    if is_caida_subgraph:
        print(f"  - RPKI source: Real-world ROV data (rov-collector)")
        print(f"  - RPKI role: {len(all_rpki_asns)} validators, {len(all_non_rpki_asns)} observers")
    print(f"Total announcements: {total_anns}")
    print(f"  - Best routes (FIB/selected): {total_best}")
    print(f"  - Alternative routes (Adj-RIB-In only): {total_alt}")
    if total_anns > 0:
        print(f"Attack announcements: {total_attacks} ({total_attacks/total_anns*100:.2f}%)")
    else:
        print(f"Attack announcements: {total_attacks}")
    print(f"\nAttack breakdown:")
    for attack_type in ["PREFIX_HIJACK", "SUBPREFIX_HIJACK", "BOGON_INJECTION", "ROUTE_FLAPPING"]:
        count = attack_counts.get(attack_type, 0)
        print(f"  - {attack_type}: {count}")

    print(f"\n{'='*60}")
    print(f"Dataset generation complete!")
    print(f"{'='*60}")
    print(f"Output: {base_path}")
    print(f"\nFolder structure:")
    print(f"  {base_path}/")
    print(f"  ├── observations/         # {len(all_as_observations)} individual AS observation files")
    print(f"  ├── ground_truth/")
    print(f"  │   ├── ground_truth.csv")
    print(f"  │   ├── ground_truth.json")
    print(f"  │   └── as_classification.json")
    print(f"  ├── as_classification.json")
    if is_small_mode and topology_data:
        print(f"  ├── topology.json          # Topology graph (nodes, edges, DOT)")
        print(f"  ├── topology.dot           # Graphviz DOT file")
    print(f"  └── README.md")

    # Auto-copy to BGP-Sentry project if it exists
    bgpsentry_dataset = Path("/home/anik/code/BGP-Sentry/dataset")
    if bgpsentry_dataset.exists():
        dest = bgpsentry_dataset / base_path.name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(base_path, dest)
        print(f"\n[Copy] Copied dataset to {dest}")
    # Also copy DATASET_METHODOLOGY.md if it exists
    methodology_src = Path("dataset/DATASET_METHODOLOGY.md")
    if methodology_src.exists() and bgpsentry_dataset.exists():
        shutil.copy2(methodology_src, bgpsentry_dataset / "DATASET_METHODOLOGY.md")
        print(f"[Copy] Copied DATASET_METHODOLOGY.md to {bgpsentry_dataset}")

    return base_path


def _generate_zoo_readme(
    topology_name, node_count, folder_name,
    all_as_observations, all_rpki_asns, all_non_rpki_asns,
    total_anns, total_attacks, attack_counts,
    percent_adoption=0.37,
):
    """Generate README for a Topology Zoo dataset."""
    attack_pct = (total_attacks / total_anns * 100) if total_anns > 0 else 0
    return f"""# BGPSentry Dataset - {topology_name} Topology ({node_count} Nodes)

> **Note:** This dataset uses a **Zoo topology** with synthetic ASNs and degree-based
> RPKI heuristic. For datasets with real ASNs and real RPKI data, use `--topology caida`.
> See `DATASET_METHODOLOGY.md` for why this approach was tried and ultimately superseded.

## Overview
This dataset contains **realistic BGP observations** generated using the **bgpy** simulation framework
on the **{topology_name}** topology from the **Internet Topology Zoo**.

**All {node_count} nodes** in the topology export observations (no sampling).

## Data Source: Internet Topology Zoo

The topology comes from the **Internet Topology Zoo** project:
- **Topology**: {topology_name}
- **Nodes**: {node_count}
- **Source**: [The Internet Topology Zoo](http://www.topology-zoo.org/)
- **Citation**: Knight et al., "The Internet Topology Zoo," IEEE JSAC, 2011

### Hierarchy Inference
The original Topology Zoo data provides flat connectivity (no BGP hierarchy).
We infer customer-provider and peer relationships using **node degree**:
- **Core nodes** (degree >= 75th percentile): peer with each other (PeerLinks)
- **Core-to-edge edges**: customer-provider (core = provider)
- **Edge-to-edge edges**: higher-degree node is provider

### RPKI Adoption Model
RPKI adoption is assigned **once** before any scenario runs using a **degree-based
role model**: nodes are sorted by degree (descending) and the top {percent_adoption*100:.0f}% are
designated as RPKI adopters. This mirrors real-world deployment where large transit
providers adopted RPKI first (RoVista, Li et al., IMC 2023).

### Limitations of This Approach
- **Synthetic ASNs**: Nodes are offset GML IDs (1, 2, 3...), not real Internet ASNs
- **Intra-AS topology**: Zoo networks are router-level, not AS-level
- **Heuristic RPKI**: Degree-based adoption doesn't reflect real-world ROV deployment

## Dataset Statistics

| Metric | Value |
|--------|-------|
| **Total ASes** | {len(all_as_observations):,} |
| **RPKI ASes** | {len(all_rpki_asns):,} |
| **Non-RPKI ASes** | {len(all_non_rpki_asns):,} |
| **Total Announcements** | {total_anns:,} |
| **Total Attacks** | {total_attacks:,} ({attack_pct:.2f}%) |
| **Legitimate** | {attack_counts.get('LEGITIMATE', 0):,} |

### Attack Breakdown
| Attack Type | Count |
|-------------|-------|
| PREFIX_HIJACK | {attack_counts.get('PREFIX_HIJACK', 0):,} |
| SUBPREFIX_HIJACK | {attack_counts.get('SUBPREFIX_HIJACK', 0):,} |
| BOGON_INJECTION | {attack_counts.get('BOGON_INJECTION', 0):,} |
| ROUTE_FLAPPING | {attack_counts.get('ROUTE_FLAPPING', 0):,} |

## Folder Structure

```
{folder_name}/
├── README.md
├── as_classification.json
├── observations/               # {len(all_as_observations)} individual AS files (ALL nodes)
│   ├── AS1.json
│   ├── AS2.json
│   └── ...
└── ground_truth/
    ├── ground_truth.csv
    ├── ground_truth.json
    └── as_classification.json
```

## Citation

If you use this dataset in your research, please cite:

```bibtex
@misc{{bgpsentry_dataset_{topology_name.lower()},
  title = {{BGPSentry BGP Dataset ({topology_name} Topology)}},
  author = {{BGPSentry Team}},
  year = {{2025}},
  note = {{Generated using bgpy with {topology_name} topology from Internet Topology Zoo}}
}}

@article{{knight2011internet,
  title = {{The Internet Topology Zoo}},
  author = {{Knight, Simon and Nguyen, Hung X. and Falkner, Nick and Bowden, Rhys and Roughan, Matthew}},
  journal = {{IEEE Journal on Selected Areas in Communications}},
  volume = {{29}},
  number = {{9}},
  pages = {{1765--1775}},
  year = {{2011}}
}}
```

## Generated

- **Date**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- **Generator**: BGPSentry Dataset Generator
- **Topology**: {topology_name} (Internet Topology Zoo)
- **Status**: Legacy (superseded by CAIDA subgraph mode)
"""


def _generate_caida_readme(
    num_nodes, total_as_count, folder_name,
    all_as_observations, all_rpki_asns, all_non_rpki_asns,
    total_anns, total_attacks, attack_counts,
    attacks_per_type=5, visibility_stats=None, topology_data=None,
):
    """Generate README for a CAIDA subgraph dataset (trace-driven)."""
    attack_pct = (total_attacks / total_anns * 100) if total_anns > 0 else 0
    rpki_pct = (len(all_rpki_asns) / len(all_as_observations) * 100) if all_as_observations else 0

    vis_section = ""
    if visibility_stats:
        ps = visibility_stats.get("prefixes_per_as", {})
        os_ = visibility_stats.get("origins_per_as", {})
        vis_section = (
            "\n### Visibility Diversity\n"
            "| Metric | Min | Max | Mean | Stdev |\n"
            "|--------|-----|-----|------|-------|\n"
            f"| Prefixes per AS | {ps.get('min', 0)} | {ps.get('max', 0)} "
            f"| {ps.get('mean', 0):.1f} | {ps.get('stdev', 0):.1f} |\n"
            f"| Origins per AS | {os_.get('min', 0)} | {os_.get('max', 0)} "
            f"| {os_.get('mean', 0):.1f} | {os_.get('stdev', 0):.1f} |\n"
        )

    topo_section = ""
    if topology_data:
        nodes = topology_data.get("nodes", [])
        edges = topology_data.get("edges", [])
        dot_str = topology_data.get("dot", "")

        # Node table
        node_rows = ""
        for n in nodes:
            rpki_str = "Yes" if n["rpki"] else "No"
            node_rows += f"| AS{n['asn']} | {n['type']} | {rpki_str} | {n['degree']} |\n"

        # Edge table
        edge_rows = ""
        for e in edges:
            if e["relationship"] == "customer-provider":
                edge_rows += f"| AS{e['provider']} | AS{e['customer']} | customer-provider |\n"
            else:
                edge_rows += f"| AS{e['source']} | AS{e['target']} | peer-peer |\n"

        topo_section = f"""
## Topology Graph

> This section is generated for small topology mode. Files: `topology.json`, `topology.dot`

### Nodes ({len(nodes)})

| ASN | Type | RPKI | Degree |
|-----|------|------|--------|
{node_rows}
### Edges ({len(edges)})

| Source | Target | Relationship |
|--------|--------|-------------|
{edge_rows}
### DOT Format (Graphviz)

Paste into [graphviz.org](https://dreampuf.github.io/GraphvizOnline/) to visualize:

```dot
{dot_str}
```
"""

    return f"""# BGPSentry Dataset - CAIDA Subgraph ({total_as_count} Nodes, Trace-Driven)

## Overview

This dataset contains **trace-driven BGP observations** generated using the **bgpy** simulation
framework on a **connected subgraph** extracted from the real **CAIDA AS-level Internet topology**.

**Trace-driven design**: Topology from CAIDA, RPKI from rov-collector, prefix counts proportional
to real AS sizes, propagation via Gao-Rexford — only attack *injection* is simulated, as real BGP
feeds lack ground truth labels.

Key properties:
- **Real ASNs** from the actual Internet (e.g., AS7018 AT&T, AS13335 Cloudflare)
- **Real customer-provider and peer relationships** from CAIDA
- **Real RPKI/ROV deployment data** from rov-collector (6 measurement sources)
- **Stratified hierarchical sampling** preserving Internet tier structure
- **Dynamic per-AS prefix counts** proportional to AS type
- **Multiple attack instances** ({attacks_per_type} per type) with different victim/attacker pairs
- **Per-hop convergence jitter** modeling BGP MRAI timer dynamics
- **All {total_as_count} nodes** exported (no sampling) for blockchain consensus integrity

## Data Sources

### Topology: CAIDA AS Relationships Dataset

- **Source**: [CAIDA AS Relationships](https://www.caida.org/catalog/datasets/as-relationships/)
- **Method**: Stratified hierarchical sampling (all input_clique + proportional transit/multihomed/stubs)
- **Full topology**: ~73,000 ASes with real customer-provider and peer links
- **Connectivity**: Union-find component detection + BFS shortest-path bridge reconnection

> CAIDA infers AS relationships from BGP routing data collected by RouteViews and RIPE RIS.
> Subgraph preserves the Internet's hierarchical tier structure via stratified sampling from CAIDA AS groups.

### RPKI Data: rov-collector (6 Sources)

RPKI/ROV deployment status is determined by **real measurement data**, not heuristics:

| Source | Method | Reference |
|--------|--------|-----------|
| **RoVista** | Active measurement of ROV filtering | Li et al., IMC 2023 |
| **APNIC** | ROV measurement via APNIC labs | APNIC Research |
| **TMA** | Traffic and routing analysis | TMA Research |
| **FRIENDS** | Collaborative ROV measurement | FRIENDS Project |
| **IsBGPSafeYet** | Community-maintained ROV status | Cloudflare |
| **rpki.net** | RPKI repository monitoring | rpki.net |

### Prefix Assignment

Per-AS prefix counts proportional to AS type, consistent with observed Internet prefix distribution
where large transit providers originate orders of magnitude more prefixes than stub ASes (Huston, APNIC):
- **Input clique**: 20-50 prefixes (/16-/20)
- **Transit**: 5-20 prefixes (/18-/24)
- **Multihomed**: 2-5 prefixes (/22-/24)
- **Stubs**: 1-3 prefixes (/24)

### Timestamp Model

Per-hop convergence delay follows the BGP MRAI timer (RFC 4271, default 30s) with jitter,
consistent with measured convergence dynamics (Labovitz et al., 2001):
- Path length 1: +0.5-15s
- Path length 3: +1.5-45s
- Path length 6: +3-90s

### Blockchain Role Assignment

In BGPSentry's **Proof of Population** consensus:
- **RPKI-enabled ASes** = **Blockchain validators** (can vote in consensus)
- **Non-RPKI ASes** = **Observers** (submit data but cannot vote)

This mapping is stored in `as_classification.json` under the `rpki_role` field.

## Simulation Framework: bgpy

1. **Subgraph extraction**: Stratified hierarchical sampling from CAIDA (preserves tier ratios)
2. **RPKI assignment**: Real ROV data from rov-collector (not degree heuristic)
3. **Prefix assignment**: Dynamic per-AS counts proportional to type
4. **BGP Engine**: `SimulationEngine` with Gao-Rexford propagation model
5. **Scenarios**: Legitimate warm-ups + {attacks_per_type} attack instances per type (4 types)
6. **Post-processing**: Per-hop convergence jitter on timestamps
7. **Extraction**: Full Adj-RIB-In capture from every AS (ALL nodes, no sampling)

## Dataset Statistics

| Metric | Value |
|--------|-------|
| **Total ASes** | {len(all_as_observations):,} |
| **RPKI ASes (validators)** | {len(all_rpki_asns):,} ({rpki_pct:.1f}%) |
| **Non-RPKI ASes (observers)** | {len(all_non_rpki_asns):,} ({100-rpki_pct:.1f}%) |
| **Total Announcements** | {total_anns:,} |
| **Total Attacks** | {total_attacks:,} ({attack_pct:.2f}%) |
| **Legitimate** | {attack_counts.get('LEGITIMATE', 0):,} |
| **Attacks per type** | {attacks_per_type} |
| **RPKI Source** | rov-collector (6 real measurement sources) |
| **Topology Source** | CAIDA AS Relationships (stratified sampling) |

### Attack Breakdown
| Attack Type | Count |
|-------------|-------|
| PREFIX_HIJACK | {attack_counts.get('PREFIX_HIJACK', 0):,} |
| SUBPREFIX_HIJACK | {attack_counts.get('SUBPREFIX_HIJACK', 0):,} |
| BOGON_INJECTION | {attack_counts.get('BOGON_INJECTION', 0):,} |
| ROUTE_FLAPPING | {attack_counts.get('ROUTE_FLAPPING', 0):,} |
{vis_section}{topo_section}
## Folder Structure

```
{folder_name}/
├── README.md
├── as_classification.json        # Real RPKI data + blockchain roles + visibility stats
{"├── topology.json                 # Topology graph (nodes, edges, DOT)" if topology_data else ""}
{"├── topology.dot                  # Graphviz DOT file for visualization" if topology_data else ""}
├── observations/                  # {len(all_as_observations)} individual AS files (ALL nodes, real ASNs)
│   ├── AS<real_asn>.json
│   └── ...
└── ground_truth/
    ├── ground_truth.csv
    ├── ground_truth.json
    └── as_classification.json
```

## Citation

If you use this dataset in your research, please cite:

```bibtex
@misc{{bgpsentry_dataset_caida,
  title = {{BGPSentry BGP Dataset (CAIDA Subgraph, {total_as_count} Nodes)}},
  author = {{BGPSentry Team}},
  year = {{2025}},
  note = {{Trace-driven dataset using bgpy with CAIDA topology, real RPKI data, and stratified sampling}}
}}

@misc{{caida_as_relationships,
  title = {{CAIDA AS Relationships Dataset}},
  author = {{Center for Applied Internet Data Analysis (CAIDA)}},
  howpublished = {{\\url{{https://www.caida.org/catalog/datasets/as-relationships/}}}},
  year = {{2024}}
}}

@inproceedings{{li2023rovista,
  title = {{RoVista: Measuring and Analyzing the Route Origin Validation (ROV) in RPKI}},
  author = {{Li, Weitong and Chunhui, Liang and Testart, Cecilia and Calder, Matt and Claffy, KC}},
  booktitle = {{ACM Internet Measurement Conference (IMC)}},
  year = {{2023}}
}}
```

## Generated

- **Date**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- **Generator**: BGPSentry Dataset Generator (Trace-Driven Edition)
- **Mode**: CAIDA Subgraph (stratified sampling, real RPKI, dynamic prefixes)
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate BGPSentry dataset with individual AS observations"
    )
    parser.add_argument(
        "--nodes",
        type=int,
        default=200,
        help="Number of nodes in CAIDA subgraph (default: 200). Ignored for Zoo topologies."
    )
    parser.add_argument(
        "--output",
        type=str,
        default="dataset",
        help="Output directory (default: dataset)"
    )
    parser.add_argument(
        "--adoption",
        type=float,
        default=0.37,
        help="RPKI adoption rate for Zoo topologies (default: 0.37). Ignored for CAIDA mode (uses real data)."
    )
    parser.add_argument(
        "--legitimate-scenarios",
        type=int,
        default=60,
        help="Number of legitimate scenarios (default: 60, targets ~6%% attack ratio)"
    )
    parser.add_argument(
        "--topology",
        type=str,
        default="caida",
        choices=["caida", "ASN", "Vlt", "Tiscali"],
        help="Topology: caida (default, real ASNs + real RPKI) or Zoo network (ASN=18, Vlt=92, Tiscali=161)"
    )
    parser.add_argument(
        "--seed-asn",
        type=int,
        default=None,
        help="Seed ASN for CAIDA subgraph (kept for compat, ignored in stratified mode)."
    )
    parser.add_argument(
        "--attacks-per-type",
        type=int,
        default=5,
        help="Number of attack instances per attack type (default: 5)"
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Random seed for reproducibility (default: None)"
    )
    parser.add_argument(
        "--small",
        action="store_true",
        default=False,
        help="Use small topology mode (top-down walk, 10-25 nodes). "
             "Reduces prefix counts, legitimate scenarios (10), and attacks per type (2)."
    )

    args = parser.parse_args()

    generate_dataset(
        num_nodes=args.nodes,
        output_dir=args.output,
        percent_adoption=args.adoption,
        num_legitimate_scenarios=args.legitimate_scenarios,
        topology=args.topology,
        seed_asn=args.seed_asn,
        attacks_per_type=args.attacks_per_type,
        seed=args.seed,
        small=args.small,
    )

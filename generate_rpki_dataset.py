#!/usr/bin/env python3
"""
BGPSentry Dataset Generator

Generates a labeled dataset of BGP announcements with individual AS observations.
Each AS (RPKI and non-RPKI) gets its own JSON file with the announcements it observed.

Supports two topology modes:

1. CAIDA Subgraph (recommended, default):
   - Extracts a connected subgraph from the real CAIDA AS-level Internet topology
   - Uses real-world RPKI/ROV data from rov-collector (6 sources incl. RoVista)
   - RPKI-enabled ASes = blockchain validators; non-RPKI = observers
   - All nodes exported (no sampling) for blockchain consensus integrity

2. Zoo Topologies (legacy, for backward compatibility):
   - Uses Internet Topology Zoo GML files (ASN=18, Vlt=92, Tiscali=161)
   - Synthetic ASNs with degree-based RPKI heuristic
   - Kept for reproducibility of earlier experiments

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
    python generate_rpki_dataset.py                           # CAIDA subgraph (default, 200 nodes)
    python generate_rpki_dataset.py --topology caida --nodes 200
    python generate_rpki_dataset.py --topology ASN            # Zoo topology (legacy)
    python generate_rpki_dataset.py --topology Vlt
    python generate_rpki_dataset.py --topology Tiscali
"""

import math
import re
import json
import random
import shutil
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, List, FrozenSet, Optional
from collections import defaultdict, deque

from bgpy.simulation_engine import ROV, BGP, SimulationEngine, Announcement
from bgpy.simulation_framework import (
    ScenarioConfig,
    PrefixHijack,
    SubprefixHijack,
    BogonInjection,
    RouteFlapping,
)
from bgpy.simulation_framework.scenarios.custom_scenarios.victims_prefix import VictimsPrefix
from bgpy.as_graphs import (
    ASGraph,
    ASGraphInfo,
    CAIDAASGraphConstructor,
    CustomerProviderLink as CPLink,
    PeerLink,
)
from bgpy.shared.enums import Timestamps, Relationships, Prefixes
from bgpy.utils import get_real_world_rov_asn_cls_dict

# Path to Topology Zoo GML files bundled with bgpy
TOPOLOGY_DIR = Path(__file__).parent / "bgpy" / "as_graphs" / "topologies"

# Available Zoo topologies: name -> GML filename
ZOO_TOPOLOGIES = {
    "ASN": "ASN/ASN.gml",
    "Vlt": "Vlt/Vlt.gml",
    "Tiscali": "Tiscali/Tiscali.gml",
}


# ── CAIDA Subgraph Extraction ────────────────────────────────────────
# Extract a connected subgraph from the full CAIDA AS-level topology
# (~73K real ASes) using BFS from a high-degree seed node.
# This gives us real ASNs with real customer-provider/peer relationships.

def extract_caida_subgraph(
    max_size: int = 200,
    seed_asn: Optional[int] = None,
) -> tuple[ASGraphInfo, set[int]]:
    """Extract a connected subgraph from the full CAIDA AS topology using BFS.

    Args:
        max_size: Maximum number of ASes in the subgraph.
        seed_asn: ASN to start BFS from. If None, picks highest-degree AS.

    Returns:
        (ASGraphInfo, set_of_real_asns) — the subgraph info and set of included ASNs.
    """
    print(f"\n[CAIDA] Building full CAIDA AS topology...")
    full_graph = CAIDAASGraphConstructor().run()
    print(f"[CAIDA] Full topology: {len(full_graph.as_dict)} ASes")

    # Pick seed: highest-degree AS if not specified
    if seed_asn is None:
        seed_as = max(full_graph.as_dict.values(), key=lambda a: len(a.neighbors))
        seed_asn = seed_as.asn
        print(f"[CAIDA] Auto-selected seed: AS{seed_asn} "
              f"(degree: {len(full_graph.as_dict[seed_asn].neighbors)})")
    else:
        if seed_asn not in full_graph.as_dict:
            raise ValueError(f"Seed ASN {seed_asn} not found in CAIDA topology")
        print(f"[CAIDA] User-specified seed: AS{seed_asn} "
              f"(degree: {len(full_graph.as_dict[seed_asn].neighbors)})")

    # BFS to collect max_size nodes (guarantees connectivity)
    visited: set[int] = set()
    queue: deque[int] = deque([seed_asn])
    visited.add(seed_asn)

    while queue and len(visited) < max_size:
        current_asn = queue.popleft()
        current_as = full_graph.as_dict[current_asn]
        for neighbor in current_as.neighbors:
            if neighbor.asn not in visited:
                visited.add(neighbor.asn)
                queue.append(neighbor.asn)
                if len(visited) >= max_size:
                    break

    subgraph_asns = frozenset(visited)
    print(f"[CAIDA] Subgraph: {len(subgraph_asns)} ASes (BFS from AS{seed_asn})")

    # Reconstruct links from AS objects' relationships
    # (only keep links where BOTH endpoints are in the subgraph)
    cp_links: set[CPLink] = set()
    peer_links_set: set[PeerLink] = set()

    for asn in subgraph_asns:
        as_obj = full_graph.as_dict[asn]

        # Customer-provider links where this AS is customer
        for provider in as_obj.providers:
            if provider.asn in subgraph_asns:
                cp_links.add(CPLink(customer_asn=asn, provider_asn=provider.asn))

        # Customer-provider links where this AS is provider
        for customer in as_obj.customers:
            if customer.asn in subgraph_asns:
                cp_links.add(CPLink(customer_asn=customer.asn, provider_asn=asn))

        # Peer links
        for peer in as_obj.peers:
            if peer.asn in subgraph_asns:
                peer_links_set.add(PeerLink(as_obj.asn, peer.asn))

    # Filter input_clique and IXP ASNs to subgraph
    input_clique_asns = frozenset(
        asn for asn in subgraph_asns
        if full_graph.as_dict[asn].input_clique
    )
    ixp_asns = frozenset(
        asn for asn in subgraph_asns
        if full_graph.as_dict[asn].ixp
    )

    # Compute topology stats before freeing full graph
    stubs = sum(
        1 for asn in subgraph_asns
        if len(full_graph.as_dict[asn].customers) == 0
        and len(full_graph.as_dict[asn].neighbors) == 1
    )
    transits = sum(
        1 for asn in subgraph_asns
        if len(full_graph.as_dict[asn].customers) > 0
    )
    multihomed = len(subgraph_asns) - stubs - transits

    print(f"[CAIDA] Subgraph links: {len(cp_links)} CP + {len(peer_links_set)} peer")
    print(f"[CAIDA] Input clique in subgraph: {len(input_clique_asns)}")
    print(f"[CAIDA] IXP ASNs in subgraph: {len(ixp_asns)}")
    print(f"[CAIDA] Stubs: {stubs}, Multihomed: {multihomed}, Transit: {transits}")

    # Free the full graph to save memory
    del full_graph

    as_graph_info = ASGraphInfo(
        customer_provider_links=frozenset(cp_links),
        peer_links=frozenset(peer_links_set),
        input_clique_asns=input_clique_asns,
        ixp_asns=ixp_asns,
    )

    return as_graph_info, set(subgraph_asns)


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
) -> tuple:
    """
    Run a scenario and extract observations from all nodes.

    If as_graph_info is provided, builds ASGraph from it (Zoo or CAIDA subgraph).
    Otherwise, uses CAIDAASGraphConstructor (full CAIDA topology).
    """
    print(f"\n{'='*60}")
    print(f"Running {scenario_type.upper()} scenario")
    print(f"{'='*60}")

    Timestamps.set_base_timestamp()
    base_time = Timestamps.get_base_timestamp()

    print(f"[1] Building AS topology...")
    if as_graph_info is not None:
        as_graph = ASGraph(as_graph_info)
    else:
        as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)
    print(f"    Loaded {len(engine.as_graph.as_dict)} ASes")

    print(f"[2] Creating scenario...")
    config = ScenarioConfig(
        ScenarioCls=scenario_cls,
        AdoptPolicyCls=BGP,
        BasePolicyCls=BGP,
    )

    scenario = config.ScenarioCls(
        scenario_config=config,
        percent_adoption=percent_adoption,
        engine=engine,
    )

    all_asns = set(engine.as_graph.as_dict.keys())
    if fixed_rpki_asns is not None:
        rpki_asns = fixed_rpki_asns & all_asns  # intersect in case of mismatch
        non_rpki_asns = all_asns - rpki_asns
    else:
        rpki_asns = scenario.adopting_asns
        non_rpki_asns = all_asns - rpki_asns

    print(f"    Victim ASes: {list(scenario.victim_asns)}")
    print(f"    Attacker ASes: {list(scenario.attacker_asns)}")
    print(f"    Total RPKI nodes: {len(rpki_asns)}")
    print(f"    Total non-RPKI nodes: {len(non_rpki_asns)}")

    # For fixed topologies (Zoo or CAIDA subgraph), export ALL nodes (no sampling)
    effective_sample = None if as_graph_info is not None else num_nodes
    if effective_sample:
        print(f"    Sampling {effective_sample} nodes for dataset")
    else:
        print(f"    Exporting ALL {len(all_asns)} nodes (fixed topology)")

    print(f"[3] Setting up simulation...")
    engine.setup(scenario)

    # Install interceptors AFTER setup (policies are assigned) but BEFORE run
    print(f"    Installing Adj-RIB-In interceptors...")
    adj_rib_in = install_ann_interceptors(engine)

    print(f"[4] Running BGP propagation...")
    num_rounds = max(3, getattr(scenario, 'propagation_rounds', 1) or scenario.min_propagation_rounds)
    for round_num in range(num_rounds):
        engine.run(propagation_round=round_num, scenario=scenario)
    print(f"    Completed {num_rounds} propagation rounds")

    print(f"[5] Extracting node observations...")
    observations, sampled_rpki, sampled_non_rpki = extract_all_node_observations(
        engine=engine,
        rpki_asns=rpki_asns,
        attacker_asns=scenario.attacker_asns,
        victim_asns=scenario.victim_asns,
        scenario_type=scenario_type,
        sample_size=effective_sample,
        adj_rib_in=adj_rib_in,
    )
    print(f"    Extracted observations from {len(observations)} nodes")
    print(f"    RPKI nodes: {len(sampled_rpki)}, Non-RPKI nodes: {len(sampled_non_rpki)}")

    total_anns = sum(len(anns) for anns in observations.values())
    attack_anns = sum(
        sum(1 for ann in anns if ann['is_attack'])
        for anns in observations.values()
    )

    print(f"    Total announcements: {total_anns}")
    print(f"    Attack announcements: {attack_anns}")
    print(f"    Legitimate announcements: {total_anns - attack_anns}")

    metadata = {
        "scenario_type": scenario_type,
        "scenario_class": scenario_cls.__name__,
        "base_timestamp": base_time,
        "base_time_readable": datetime.fromtimestamp(base_time).strftime('%Y-%m-%d %H:%M:%S'),
        "victim_asns": list(scenario.victim_asns),
        "attacker_asns": list(scenario.attacker_asns),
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
):
    """
    Generate dataset with individual AS observation files.

    Args:
        num_nodes: Number of nodes for CAIDA subgraph (ignored for Zoo topologies).
        output_dir: Output directory path.
        percent_adoption: RPKI adoption rate (only used for Zoo fallback).
        num_legitimate_scenarios: Number of legitimate warm-up scenarios.
        topology: 'caida' (default), 'ASN', 'Vlt', or 'Tiscali'.
        seed_asn: Optional BFS seed ASN for CAIDA subgraph mode.
    """
    # Track whether we're using CAIDA subgraph mode (for metadata)
    is_caida_subgraph = False

    # Resolve topology
    as_graph_info = None
    fixed_rpki_asns = None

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
        # ── CAIDA Subgraph Mode (recommended) ──
        is_caida_subgraph = True

        print("=" * 60)
        print(f"BGPSentry Dataset Generator (CAIDA Subgraph)")
        print(f"Extracting {num_nodes}-node connected subgraph from real CAIDA topology")
        print(f"RPKI data: Real-world ROV deployment from rov-collector (6 sources)")
        print("=" * 60)

        # Step 1: Extract connected subgraph from CAIDA
        as_graph_info, subgraph_asns = extract_caida_subgraph(
            max_size=num_nodes,
            seed_asn=seed_asn,
        )
        total_as_count = len(subgraph_asns)

        # Step 2: Get real RPKI data from rov-collector
        fixed_rpki_asns = get_rpki_asns_from_rov_collector(subgraph_asns)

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
        import shutil
        shutil.rmtree(base_path)

    base_path.mkdir(parents=True, exist_ok=True)
    observations_path.mkdir(exist_ok=True)
    ground_truth_path.mkdir(exist_ok=True)

    print(f"\nDataset folder: {base_path}")

    # Collect all observations per AS
    all_as_observations = {}  # asn -> list of announcements
    scenario_metadata = {}

    # For fixed topologies (Zoo or CAIDA subgraph) with fixed RPKI sets,
    # pre-compute the classification so it's consistent across all scenarios
    if fixed_rpki_asns is not None:
        all_rpki_asns = set(fixed_rpki_asns)
        all_non_rpki_asns = set(as_graph_info.asns) - all_rpki_asns
    else:
        all_rpki_asns = set()
        all_non_rpki_asns = set()

    # ── PHASE 1: LEGITIMATE WARM-UP ────────────────────────────
    print(f"\n{'='*60}")
    print(f"PHASE 1: LEGITIMATE WARM-UP ({num_legitimate_scenarios} scenarios)")
    print(f"Establishing baseline routes before attack injection...")
    print(f"{'='*60}")

    for i in range(num_legitimate_scenarios):
        print(f"\n--- Legitimate scenario {i+1}/{num_legitimate_scenarios} ---")
        observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
            scenario_cls=VictimsPrefix,
            scenario_type="legitimate",
            num_nodes=num_nodes,
            percent_adoption=percent_adoption,
            as_graph_info=as_graph_info,
            fixed_rpki_asns=fixed_rpki_asns,
        )

        for asn, anns in observations.items():
            if asn not in all_as_observations:
                all_as_observations[asn] = []
            all_as_observations[asn].extend(anns)

        # Only accumulate for non-fixed RPKI mode
        if fixed_rpki_asns is None:
            all_rpki_asns.update(sampled_rpki)
            all_non_rpki_asns.update(sampled_non_rpki)

    # ── PHASE 2: ATTACK INJECTION ─────────────────────────────
    attack_scenarios = [
        (PrefixHijack, "prefix_hijack"),
        (SubprefixHijack, "subprefix_hijack"),
        (BogonInjection, "bogon_injection"),
        (RouteFlapping, "route_flapping"),
    ]

    print(f"\n{'='*60}")
    print(f"PHASE 2: ATTACK INJECTION ({len(attack_scenarios)} scenarios)")
    print(f"Injecting attacks into the converged network...")
    print(f"{'='*60}")

    for scenario_cls, scenario_type in attack_scenarios:
        observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
            scenario_cls=scenario_cls,
            scenario_type=scenario_type,
            num_nodes=num_nodes,
            percent_adoption=percent_adoption,
            as_graph_info=as_graph_info,
            fixed_rpki_asns=fixed_rpki_asns,
        )

        for asn, anns in observations.items():
            if asn not in all_as_observations:
                all_as_observations[asn] = []
            all_as_observations[asn].extend(anns)

        # Only accumulate for non-fixed RPKI mode
        if fixed_rpki_asns is None:
            all_rpki_asns.update(sampled_rpki)
            all_non_rpki_asns.update(sampled_non_rpki)
        scenario_metadata[scenario_type] = metadata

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
        as_classification["subgraph_method"] = "BFS from highest-degree AS"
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
):
    """Generate README for a CAIDA subgraph dataset."""
    attack_pct = (total_attacks / total_anns * 100) if total_anns > 0 else 0
    rpki_pct = (len(all_rpki_asns) / len(all_as_observations) * 100) if all_as_observations else 0
    return f"""# BGPSentry Dataset - CAIDA Subgraph ({total_as_count} Nodes)

## Overview

This dataset contains **realistic BGP observations** generated using the **bgpy** simulation
framework on a **connected subgraph** extracted from the real **CAIDA AS-level Internet topology**.

Unlike the earlier Zoo topology datasets (ASN, Vlt, Tiscali), this dataset uses:
- **Real ASNs** from the actual Internet (e.g., AS7018 AT&T, AS13335 Cloudflare)
- **Real customer-provider and peer relationships** from CAIDA
- **Real RPKI/ROV deployment data** from rov-collector (6 measurement sources)
- **All {total_as_count} nodes** exported (no sampling) for blockchain consensus integrity

### Why This Approach?

Previous iterations used Internet Topology Zoo networks, which are **intra-AS router-level**
topologies with synthetic ASNs and degree-based RPKI heuristics. Those were discarded because:

1. **Not AS-level**: Zoo networks represent routers within a single ISP, not the inter-AS topology
2. **Synthetic ASNs**: Nodes are numbered 1, 2, 3... not real Internet AS numbers
3. **Fake RPKI**: RPKI status was assigned by node degree, not real-world ROV deployment
4. **No real relationships**: Customer-provider hierarchy was inferred from degree, not from
   actual BGP routing data

See `DATASET_METHODOLOGY.md` for the full evolution of dataset approaches.

## Data Sources

### Topology: CAIDA AS Relationships Dataset

- **Source**: [CAIDA AS Relationships](https://www.caida.org/catalog/datasets/as-relationships/)
- **Method**: BFS from highest-degree AS to extract {total_as_count}-node connected subgraph
- **Full topology**: ~73,000 ASes with real customer-provider and peer links
- **Subgraph guarantee**: Connected (BFS ensures all nodes are reachable from seed)

> CAIDA infers AS relationships from BGP routing data collected by RouteViews and RIPE RIS.
> The dataset is updated periodically and is the gold standard for AS-level topology research.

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

Each AS's ROV adoption probability is aggregated across all sources.
The `rov-collector` library (used by bgpy) handles data collection and aggregation.

### Blockchain Role Assignment

In BGPSentry's **Proof of Population** consensus:
- **RPKI-enabled ASes** = **Blockchain validators** (can vote in consensus)
- **Non-RPKI ASes** = **Observers** (submit data but cannot vote)

This mapping is stored in `as_classification.json` under the `rpki_role` field.

## Simulation Framework: bgpy

1. **Subgraph extraction**: BFS from highest-degree AS in full CAIDA topology
2. **RPKI assignment**: Real ROV data from rov-collector (not degree heuristic)
3. **BGP Engine**: `SimulationEngine` with Gao-Rexford propagation model
4. **Scenarios**: 60 legitimate warm-up + 4 attack scenarios
5. **Extraction**: Full Adj-RIB-In capture from every AS (ALL nodes, no sampling)

## Dataset Statistics

| Metric | Value |
|--------|-------|
| **Total ASes** | {len(all_as_observations):,} |
| **RPKI ASes (validators)** | {len(all_rpki_asns):,} ({rpki_pct:.1f}%) |
| **Non-RPKI ASes (observers)** | {len(all_non_rpki_asns):,} ({100-rpki_pct:.1f}%) |
| **Total Announcements** | {total_anns:,} |
| **Total Attacks** | {total_attacks:,} ({attack_pct:.2f}%) |
| **Legitimate** | {attack_counts.get('LEGITIMATE', 0):,} |
| **RPKI Source** | rov-collector (6 real measurement sources) |
| **Topology Source** | CAIDA AS Relationships |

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
├── as_classification.json        # Real RPKI data + blockchain roles
├── observations/                  # {len(all_as_observations)} individual AS files (ALL nodes, real ASNs)
│   ├── AS<real_asn>.json
│   └── ...
└── ground_truth/
    ├── ground_truth.csv
    ├── ground_truth.json
    └── as_classification.json
```

## as_classification.json Schema

```json
{{
  "rpki_source": "rov-collector (RoVista, APNIC, TMA, FRIENDS, IsBGPSafeYet, rpki.net)",
  "topology_source": "CAIDA AS Relationships Dataset",
  "subgraph_method": "BFS from highest-degree AS",
  "rpki_role": {{
    "<asn>": "blockchain_validator",  // RPKI-enabled: can vote
    "<asn>": "observer"               // Non-RPKI: submits data only
  }}
}}
```

## Citation

If you use this dataset in your research, please cite:

```bibtex
@misc{{bgpsentry_dataset_caida,
  title = {{BGPSentry BGP Dataset (CAIDA Subgraph, {total_as_count} Nodes)}},
  author = {{BGPSentry Team}},
  year = {{2025}},
  note = {{Generated using bgpy with CAIDA AS topology and real RPKI data from rov-collector}}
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
- **Generator**: BGPSentry Dataset Generator
- **Mode**: CAIDA Subgraph (real ASNs, real RPKI data)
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
        help="BFS seed ASN for CAIDA subgraph (default: highest-degree AS). Ignored for Zoo topologies."
    )

    args = parser.parse_args()

    generate_dataset(
        num_nodes=args.nodes,
        output_dir=args.output,
        percent_adoption=args.adoption,
        num_legitimate_scenarios=args.legitimate_scenarios,
        topology=args.topology,
        seed_asn=args.seed_asn,
    )

# BGPy Project Memory

## What is BGPy?
BGPy is a leading Python BGP (Border Gateway Protocol) security simulator. It simulates the entire internet AS-level topology (~73,000 ASes) on a laptop. Used by NIST and multiple research teams; peer-reviewed and published.

## Repository Structure
```
bgpy_pkg/
├── bgpy/                          # Core package
│   ├── as_graphs/                 # Topology management (CAIDA data)
│   │   ├── base/                  # ASGraph, AS, Links, Ranks
│   │   └── caida_as_graph/        # CAIDA data collector/constructor
│   ├── simulation_engine/         # BGP propagation engine
│   │   ├── announcement.py        # Frozen dataclass: prefix, as_path, etc.
│   │   ├── policies/              # 20+ routing policies
│   │   │   ├── bgp/               # Base BGP (Gao-Rexford model)
│   │   │   ├── rov/               # Route Origin Validation (RPKI)
│   │   │   ├── aspa/              # ASPA, ASRA, ASPAwN
│   │   │   ├── bgpsec/            # BGPSec
│   │   │   ├── bgpisec/           # BGPiSec (transitive variants)
│   │   │   ├── rovpp/             # ROV++ (v1, v2 lite/full)
│   │   │   ├── edge_filter/       # Edge filter policies
│   │   │   ├── peerlock/          # Peerlock Lite
│   │   │   ├── path_end/          # PathEnd
│   │   │   ├── only_to_customers/ # OTC (RFC 9234)
│   │   │   ├── enforce_first_as/  # Enforce First AS
│   │   │   └── rost/              # ROST
│   │   ├── ann_containers/        # LocalRIB, RIBsIn, RIBsOut, RecvQueue
│   │   └── simulation_engines/    # SimulationEngine orchestrator
│   ├── simulation_framework/      # Scenarios, analysis, graphing
│   │   ├── scenarios/             # Attack/defense scenarios
│   │   │   └── custom_scenarios/  # PrefixHijack, SubprefixHijack, RouteLeak, etc.
│   │   ├── as_graph_analyzers/    # Post-simulation analysis
│   │   ├── graph_data_aggregator/ # Multi-trial aggregation
│   │   ├── graph_factory/         # Matplotlib visualization
│   │   └── simulation.py          # Main Simulation orchestrator
│   ├── tests/                     # Comprehensive test suite
│   │   ├── engine_tests/          # 30+ visual regression tests (ex_000-ex_030)
│   │   └── framework_tests/       # System + unit tests
│   ├── shared/                    # Enums, constants, exceptions
│   └── utils/                     # Helper utilities
├── Root scripts (BGPSentry integration):
│   ├── export_for_bgpsentry.py
│   ├── extract_announcements_*.py
│   ├── generate_rpki_dataset.py   # ML dataset generation
│   └── bgpy_bgpsentry_integration.py
├── docs/                          # Analysis documentation
├── dataset/                       # Generated datasets
└── pyproject.toml                 # v13.0.9, Python >=3.10
```

## Core Architecture

### Simulation Flow
1. **Topology**: CAIDAASGraphConstructor downloads/caches CAIDA AS relationships, builds ASGraph with ~73K ASes
2. **Engine Setup**: SimulationEngine assigns policies to ASes, seeds victim/attacker announcements into LocalRIBs
3. **Propagation** (Gao-Rexford model):
   - Providers: stubs -> input_clique (ascending rank)
   - Peers: all ASes simultaneously
   - Customers: input_clique -> stubs (descending rank)
4. **Analysis**: ASGraphAnalyzer checks each AS's LocalRIB -> ATTACKER_SUCCESS / VICTIM_SUCCESS / DISCONNECTED
5. **Aggregation/Graphing**: Multi-trial stats, matplotlib output

### Key Classes
- **ASGraph** (`as_graphs/base/as_graph/as_graph.py`): Full topology, propagation_ranks, as_groups
- **AS** (`as_graphs/base/as_graph/base_as.py`): ASN, peers/customers/providers, policy, stub/multihomed/transit
- **Announcement** (`simulation_engine/announcement.py`): Frozen dataclass - prefix, as_path, next_hop_asn, seed_asn, recv_relationship, timestamp
- **Policy** (`simulation_engine/policies/policy.py`): Abstract base - receive_ann(), process_incoming_anns(), propagate_to_*()
- **BGP** (`simulation_engine/policies/bgp/bgp/bgp.py`): Gao-Rexford: local_pref > as_path_length > tiebreak
- **ROV** (`simulation_engine/policies/rov/rov.py`): Extends BGP with ROA validation
- **SimulationEngine** (`simulation_engine/simulation_engines/simulation_engine.py`): setup(), run(), _propagate()
- **Scenario** (`simulation_framework/scenarios/scenario.py`): Selects attackers/victims/adopters, generates announcements/ROAs
- **Simulation** (`simulation_framework/simulation.py`): Multi-trial orchestrator with parallel execution

### Attack Scenarios
- **Pre-ROV**: PrefixHijack, SubprefixHijack, RouteFlapping, BogonInjection
- **Post-ROV**: ForgedOriginPrefixHijack, ShortestPathPrefixHijack, SuperprefixPrefixHijack, FirstASNStrippingPrefixHijack
- **Non-Routed**: NonRoutedPrefixHijack, NonRoutedSuperprefixHijack
- **Other**: ValidPrefix (baseline), AccidentalRouteLeak

### BGPSentry Integration
The project was modified with realistic Unix timestamps (enums.py: Timestamps class) to export simulation data for BGPSentry blockchain-based BGP monitoring. Scripts at root level handle extraction and export.

### Dataset Generation
`generate_rpki_dataset.py` creates labeled ML datasets: per-AS observations (JSON) + ground truth labels (LEGITIMATE/PREFIX_HIJACK/etc.)

## Commands
- **Run tests**: `pytest bgpy/tests/` (markers: slow, framework, unit_tests, engine)
- **Install**: `pip install -e .[test]` (editable with test deps)
- **Linting**: ruff, mypy (strict), black, isort
- **Entry point**: `bgpy` CLI -> `bgpy/__main__.py`

## Key Dependencies
- roa-checker, rov-collector (RPKI)
- yamlable (serialization), frozendict
- matplotlib, graphviz (visualization)
- requests, beautifulsoup4 (CAIDA data download)

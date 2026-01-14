#!/usr/bin/env python3
"""
BGPSentry Dataset Generator

Generates a labeled dataset of BGP announcements with individual AS observations.
Each AS (RPKI and non-RPKI) gets its own JSON file with the announcements it observed.

Attack Types:
- PREFIX_HIJACK: Attacker announces the same prefix as victim
- SUBPREFIX_HIJACK: Attacker announces a more specific subprefix
- BOGON_INJECTION: Attacker announces reserved/private IP space
- ROUTE_FLAPPING: Attacker causes route instability

Output Structure:
    dataset/100/
    ├── observations/            # Individual AS observations
    │   ├── AS12345.json        # What AS12345 observed in its RIB
    │   ├── AS67890.json        # What AS67890 observed in its RIB
    │   └── ...
    ├── ground_truth/            # Attack labels
    │   ├── ground_truth.csv
    │   ├── ground_truth.json
    │   └── as_classification.json
    ├── as_classification.json   # RPKI vs non-RPKI classification
    └── README.md

Usage:
    python generate_rpki_dataset.py --nodes 100
"""

import json
import random
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, List, FrozenSet, Optional

from bgpy.simulation_engine import ROV, BGP, SimulationEngine, Announcement
from bgpy.simulation_framework import (
    ScenarioConfig,
    PrefixHijack,
    SubprefixHijack,
    BogonInjection,
    RouteFlapping,
)
from bgpy.simulation_framework.scenarios.custom_scenarios.victims_prefix import VictimsPrefix
from bgpy.as_graphs import CAIDAASGraphConstructor
from bgpy.shared.enums import Timestamps, Relationships, Prefixes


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
) -> tuple[Dict[int, List[Dict]], set, set]:
    """
    Extract announcements heard by each AS from their local_rib

    Returns:
        (observations_dict, sampled_rpki_asns, sampled_non_rpki_asns)
    """
    observations = {}
    all_asns = set(engine.as_graph.as_dict.keys())
    non_rpki_asns = all_asns - rpki_asns

    # Sample nodes if requested
    if sample_size and sample_size < len(all_asns):
        # Sample proportionally from RPKI and non-RPKI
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

        # Get all announcements from local_rib
        for prefix, ann in as_obj.policy.local_rib.items():
            if ann is not None:
                ann_dict = announcement_to_dict(
                    ann, attacker_asns, victim_asns, scenario_type
                )
                ann_dict["observed_by_asn"] = asn
                ann_dict["observer_is_rpki"] = asn in rpki_asns
                node_observations.append(ann_dict)

        if node_observations:
            observations[asn] = node_observations

    return observations, sampled_rpki, sampled_non_rpki


def run_scenario_and_extract(
    scenario_cls,
    scenario_type: str,
    num_nodes: int,
    percent_adoption: float = 0.3,
) -> tuple:
    """
    Run a scenario and extract observations from all nodes
    """
    print(f"\n{'='*60}")
    print(f"Running {scenario_type.upper()} scenario")
    print(f"{'='*60}")

    Timestamps.set_base_timestamp()
    base_time = Timestamps.get_base_timestamp()

    print(f"[1] Building AS topology...")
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

    rpki_asns = scenario.adopting_asns
    all_asns = set(engine.as_graph.as_dict.keys())
    non_rpki_asns = all_asns - rpki_asns

    print(f"    Victim ASes: {list(scenario.victim_asns)}")
    print(f"    Attacker ASes: {list(scenario.attacker_asns)}")
    print(f"    Total RPKI nodes: {len(rpki_asns)}")
    print(f"    Total non-RPKI nodes: {len(non_rpki_asns)}")
    print(f"    Sampling {num_nodes} nodes for dataset")

    print(f"[3] Setting up simulation...")
    engine.setup(scenario)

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
        sample_size=num_nodes,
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
    percent_adoption: float = 0.3,
    num_legitimate_scenarios: int = 5,
):
    """
    Generate dataset with individual AS observation files
    """
    print("="*60)
    print(f"BGPSentry Dataset Generator")
    print(f"Generating dataset with {num_nodes} nodes (RPKI + non-RPKI)")
    print(f"Attack types: PREFIX_HIJACK, SUBPREFIX_HIJACK, BOGON_INJECTION, ROUTE_FLAPPING")
    print("="*60)

    # Create folder structure
    base_path = Path(output_dir) / str(num_nodes)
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
    all_rpki_asns = set()
    all_non_rpki_asns = set()
    scenario_metadata = {}

    # Attack scenarios
    attack_scenarios = [
        (PrefixHijack, "prefix_hijack"),
        (SubprefixHijack, "subprefix_hijack"),
        (BogonInjection, "bogon_injection"),
        (RouteFlapping, "route_flapping"),
    ]

    for scenario_cls, scenario_type in attack_scenarios:
        observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
            scenario_cls=scenario_cls,
            scenario_type=scenario_type,
            num_nodes=num_nodes,
            percent_adoption=percent_adoption,
        )

        # Merge observations
        for asn, anns in observations.items():
            if asn not in all_as_observations:
                all_as_observations[asn] = []
            all_as_observations[asn].extend(anns)

        all_rpki_asns.update(sampled_rpki)
        all_non_rpki_asns.update(sampled_non_rpki)
        scenario_metadata[scenario_type] = metadata

    # Legitimate scenarios
    print(f"\n{'='*60}")
    print(f"Running {num_legitimate_scenarios} LEGITIMATE scenarios")
    print(f"{'='*60}")

    for i in range(num_legitimate_scenarios):
        print(f"\n--- Legitimate scenario {i+1}/{num_legitimate_scenarios} ---")
        observations, rpki_asns, non_rpki_asns, sampled_rpki, sampled_non_rpki, metadata = run_scenario_and_extract(
            scenario_cls=VictimsPrefix,
            scenario_type="legitimate",
            num_nodes=num_nodes,
            percent_adoption=percent_adoption,
        )

        for asn, anns in observations.items():
            if asn not in all_as_observations:
                all_as_observations[asn] = []
            all_as_observations[asn].extend(anns)

        all_rpki_asns.update(sampled_rpki)
        all_non_rpki_asns.update(sampled_non_rpki)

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
        as_data = {
            "asn": asn,
            "is_rpki_node": is_rpki,
            "total_observations": len(anns),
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

    # Generate README (includes all summary information)
    readme_content = f"""# BGPSentry Dataset - {num_nodes} Nodes

## Overview
This dataset contains **realistic BGP observations** generated using the **bgpy** simulation framework.

**How it works:** When an AS originates an announcement, other ASes receive and store it as an **observation** in their local RIB (Routing Information Base). Just like real BGP routers, each AS in this dataset records what announcements it observed from other nodes in the network.

## How This Dataset Was Generated

### Data Source: CAIDA AS Relationships
The dataset uses real-world Internet topology from **CAIDA (Center for Applied Internet Data Analysis)**:
- **URL**: `http://data.caida.org/datasets/as-relationships/serial-2/`
- **Total ASes**: ~73,000+ real Autonomous Systems
- **Relationships**: Customer-Provider and Peer-to-Peer links inferred by CAIDA

### Simulation Framework: bgpy
The **bgpy** package simulates realistic BGP propagation:
1. **Topology Loading**: `CAIDAASGraphConstructor` downloads and parses CAIDA AS relationship data
2. **BGP Engine**: `SimulationEngine` implements BGP best path selection and announcement propagation
3. **Scenario Execution**: Attack and legitimate scenarios are run with multiple propagation rounds
4. **Observation Extraction**: Announcements are extracted from each AS's local RIB (Routing Information Base)

### Generation Process
```
┌─────────────────────────────────────────────────────────────────┐
│  1. Load CAIDA AS Topology (~73,000 ASes)                       │
│     └── Real customer-provider and peer relationships           │
│                                                                 │
│  2. Run Attack Scenarios                                        │
│     ├── PREFIX_HIJACK: Attacker claims victim's prefix          │
│     ├── SUBPREFIX_HIJACK: Attacker announces more specific      │
│     ├── BOGON_INJECTION: Attacker announces RFC1918 space       │
│     └── ROUTE_FLAPPING: Attacker causes route instability       │
│                                                                 │
│  3. Run Legitimate Scenarios                                    │
│     └── VictimsPrefix: Normal BGP announcements                 │
│                                                                 │
│  4. BGP Propagation (3+ rounds per scenario)                    │
│     └── Announcements spread through network via BGP            │
│                                                                 │
│  5. Extract Individual AS Observations                          │
│     └── Each AS records what it "sees" in its routing table     │
│                                                                 │
│  6. Save Individual AS Files                                    │
│     └── AS12345.json, AS67890.json, etc.                        │
└─────────────────────────────────────────────────────────────────┘
```

## Dataset Statistics

| Metric | Value |
|--------|-------|
| **Total ASes** | {len(all_as_observations):,} |
| **RPKI ASes** | {len(all_rpki_asns):,} |
| **Non-RPKI ASes** | {len(all_non_rpki_asns):,} |
| **Total Announcements** | {total_anns:,} |
| **Total Attacks** | {total_attacks:,} ({total_attacks/total_anns*100:.2f}%) |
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
{num_nodes}/
├── README.md                    # This file (dataset documentation)
├── as_classification.json       # RPKI vs non-RPKI classification
├── observations/                # Individual AS observation files
│   ├── AS12345.json            # What AS12345 observed
│   ├── AS67890.json            # What AS67890 observed
│   └── ... ({len(all_as_observations)} files)
└── ground_truth/                # Attack labels
    ├── ground_truth.csv
    ├── ground_truth.json
    └── as_classification.json   # Copy for convenience
```

## Individual AS Observation File Schema (observations/AS{{number}}.json)

```json
{{
  "asn": 12345,
  "is_rpki_node": true,
  "total_observations": 10,
  "attack_observations": 2,
  "legitimate_observations": 8,
  "observations": [
    {{
      "prefix": "1.2.0.0/16",
      "origin_asn": 67890,
      "as_path": [67890, 11111, 12345],
      "as_path_length": 3,
      "next_hop_asn": 11111,
      "timestamp": 1736784000,
      "timestamp_readable": "2025-01-13 12:00:00",
      "recv_relationship": "CUSTOMERS",
      "origin_type": "ATTACKER",
      "label": "PREFIX_HIJACK",
      "is_attack": true,
      "observed_by_asn": 12345,
      "observer_is_rpki": true
    }}
  ]
}}
```

## AS Classification File Schema (as_classification.json)

```json
{{
  "description": "Classification of ASes as RPKI or non-RPKI",
  "total_ases": 100,
  "rpki_count": 50,
  "non_rpki_count": 50,
  "rpki_asns": [12345, 67890, ...],
  "non_rpki_asns": [11111, 22222, ...],
  "classification": {{
    "12345": "RPKI",
    "11111": "NON_RPKI"
  }}
}}
```

## Usage Examples

### Load Individual AS Observations
```python
import json
from pathlib import Path

# Load a specific AS's observations (what it saw in its RIB)
with open("observations/AS12345.json") as f:
    as_data = json.load(f)

print(f"AS {{as_data['asn']}} is RPKI: {{as_data['is_rpki_node']}}")
print(f"Total observations: {{as_data['total_observations']}}")
print(f"Attack observations: {{as_data['attack_observations']}}")
```

### Load All AS Observations
```python
from pathlib import Path
import json

observations_dir = Path("{num_nodes}/observations")
all_observations = {{}}

for as_file in observations_dir.glob("AS*.json"):
    with open(as_file) as f:
        data = json.load(f)
        all_observations[data['asn']] = data

print(f"Loaded {{len(all_observations)}} ASes")
```

### Check AS Classification
```python
with open("as_classification.json") as f:
    classification = json.load(f)

rpki_asns = set(classification['rpki_asns'])
non_rpki_asns = set(classification['non_rpki_asns'])

# Check if a specific AS is RPKI
as_num = 12345
if as_num in rpki_asns:
    print(f"AS{{as_num}} is RPKI-enabled")
```

## Citation

If you use this dataset in your research, please cite:

```bibtex
@misc{{bgpsentry_dataset,
  title = {{BGPSentry BGP Announcements Dataset}},
  author = {{BGPSentry Team}},
  year = {{2025}},
  note = {{Generated using bgpy simulation framework with CAIDA AS topology}}
}}
```

### Data Sources
- **CAIDA AS Relationships**: https://www.caida.org/catalog/datasets/as-relationships/
- **bgpy Framework**: https://github.com/jfuruness/bgpy

## Generated

- **Date**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
- **Generator**: BGPSentry Dataset Generator
- **bgpy Version**: Using CAIDA AS Graph Constructor
"""

    with open(base_path / "README.md", 'w') as f:
        f.write(readme_content)

    print(f"\n{'='*60}")
    print(f"Dataset Statistics")
    print(f"{'='*60}")
    print(f"Total ASes: {len(all_as_observations)}")
    print(f"  - RPKI: {len(all_rpki_asns)}")
    print(f"  - Non-RPKI: {len(all_non_rpki_asns)}")
    print(f"Total announcements: {total_anns}")
    print(f"Attack announcements: {total_attacks} ({total_attacks/total_anns*100:.2f}%)")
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

    return base_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generate BGPSentry dataset with individual AS observations"
    )
    parser.add_argument(
        "--nodes",
        type=int,
        default=100,
        help="Number of nodes to sample (RPKI + non-RPKI)"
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
        default=0.3,
        help="RPKI adoption rate (default: 0.3 = 30%%)"
    )
    parser.add_argument(
        "--legitimate-scenarios",
        type=int,
        default=5,
        help="Number of legitimate scenarios to generate (default: 5)"
    )

    args = parser.parse_args()

    generate_dataset(
        num_nodes=args.nodes,
        output_dir=args.output,
        percent_adoption=args.adoption,
        num_legitimate_scenarios=args.legitimate_scenarios,
    )

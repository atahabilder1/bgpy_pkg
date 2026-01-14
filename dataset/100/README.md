# BGPSentry Dataset - 100 Nodes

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
| **Total ASes** | 892 |
| **RPKI ASes** | 450 |
| **Non-RPKI ASes** | 449 |
| **Total Announcements** | 993 |
| **Total Attacks** | 343 (34.54%) |
| **Legitimate** | 650 |

### Attack Breakdown
| Attack Type | Count |
|-------------|-------|
| PREFIX_HIJACK | 74 |
| SUBPREFIX_HIJACK | 99 |
| BOGON_INJECTION | 100 |
| ROUTE_FLAPPING | 70 |

## Folder Structure

```
100/
├── README.md                    # This file (dataset documentation)
├── as_classification.json       # RPKI vs non-RPKI classification
├── observations/                # Individual AS observation files
│   ├── AS12345.json            # What AS12345 observed
│   ├── AS67890.json            # What AS67890 observed
│   └── ... (892 files)
└── ground_truth/                # Attack labels
    ├── ground_truth.csv
    ├── ground_truth.json
    └── as_classification.json   # Copy for convenience
```

## Individual AS Observation File Schema (observations/AS{number}.json)

```json
{
  "asn": 12345,
  "is_rpki_node": true,
  "total_observations": 10,
  "attack_observations": 2,
  "legitimate_observations": 8,
  "observations": [
    {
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
    }
  ]
}
```

## AS Classification File Schema (as_classification.json)

```json
{
  "description": "Classification of ASes as RPKI or non-RPKI",
  "total_ases": 100,
  "rpki_count": 50,
  "non_rpki_count": 50,
  "rpki_asns": [12345, 67890, ...],
  "non_rpki_asns": [11111, 22222, ...],
  "classification": {
    "12345": "RPKI",
    "11111": "NON_RPKI"
  }
}
```

## Usage Examples

### Load Individual AS Observations
```python
import json
from pathlib import Path

# Load a specific AS's observations (what it saw in its RIB)
with open("observations/AS12345.json") as f:
    as_data = json.load(f)

print(f"AS {as_data['asn']} is RPKI: {as_data['is_rpki_node']}")
print(f"Total observations: {as_data['total_observations']}")
print(f"Attack observations: {as_data['attack_observations']}")
```

### Load All AS Observations
```python
from pathlib import Path
import json

observations_dir = Path("100/observations")
all_observations = {}

for as_file in observations_dir.glob("AS*.json"):
    with open(as_file) as f:
        data = json.load(f)
        all_observations[data['asn']] = data

print(f"Loaded {len(all_observations)} ASes")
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
    print(f"AS{as_num} is RPKI-enabled")
```

## Citation

If you use this dataset in your research, please cite:

```bibtex
@misc{bgpsentry_dataset,
  title = {BGPSentry BGP Announcements Dataset},
  author = {BGPSentry Team},
  year = {2025},
  note = {Generated using bgpy simulation framework with CAIDA AS topology}
}
```

### Data Sources
- **CAIDA AS Relationships**: https://www.caida.org/catalog/datasets/as-relationships/
- **bgpy Framework**: https://github.com/jfuruness/bgpy

## Generated

- **Date**: 2026-01-13 20:55:59
- **Generator**: BGPSentry Dataset Generator
- **bgpy Version**: Using CAIDA AS Graph Constructor

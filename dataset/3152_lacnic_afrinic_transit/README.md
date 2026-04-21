# BGPSentry Dataset - CAIDA Subgraph (3152 Nodes, Trace-Driven)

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
- **Multiple attack instances** (2 per type) with different victim/attacker pairs
- **Per-hop convergence jitter** modeling BGP MRAI timer dynamics
- **All 3152 nodes** exported (no sampling) for blockchain consensus integrity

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
5. **Scenarios**: Legitimate warm-ups + 2 attack instances per type (4 types)
6. **Post-processing**: Per-hop convergence jitter on timestamps
7. **Extraction**: Full Adj-RIB-In capture from every AS (ALL nodes, no sampling)

## Dataset Statistics

| Metric | Value |
|--------|-------|
| **Total ASes** | 3,104 |
| **RPKI ASes (validators)** | 1,930 (62.2%) |
| **Non-RPKI ASes (observers)** | 1,222 (37.8%) |
| **Total Announcements** | 863,288 |
| **Total Attacks** | 85,567 (9.91%) |
| **Legitimate** | 777,721 |
| **Attacks per type** | 2 |
| **RPKI Source** | rov-collector (6 real measurement sources) |
| **Topology Source** | CAIDA AS Relationships (stratified sampling) |

### Attack Breakdown
| Attack Type | Count |
|-------------|-------|
| PREFIX_HIJACK | 0 |
| SUBPREFIX_HIJACK | 19,070 |
| BOGON_INJECTION | 17,298 |
| ROUTE_FLAPPING | 48,929 |

### Visibility Diversity
| Metric | Min | Max | Mean | Stdev |
|--------|-----|-----|------|-------|
| Prefixes per AS | 1 | 90 | 88.4 | 4.4 |
| Origins per AS | 1 | 92 | 89.4 | 4.6 |

## Folder Structure

```
lacnic_afrinic_transit/
├── README.md
├── as_classification.json        # Real RPKI data + blockchain roles + visibility stats


├── observations/                  # 3104 individual AS files (ALL nodes, real ASNs)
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
@misc{bgpsentry_dataset_caida,
  title = {BGPSentry BGP Dataset (CAIDA Subgraph, 3152 Nodes)},
  author = {BGPSentry Team},
  year = {2025},
  note = {Trace-driven dataset using bgpy with CAIDA topology, real RPKI data, and stratified sampling}
}

@misc{caida_as_relationships,
  title = {CAIDA AS Relationships Dataset},
  author = {Center for Applied Internet Data Analysis (CAIDA)},
  howpublished = {\url{https://www.caida.org/catalog/datasets/as-relationships/}},
  year = {2024}
}

@inproceedings{li2023rovista,
  title = {RoVista: Measuring and Analyzing the Route Origin Validation (ROV) in RPKI},
  author = {Li, Weitong and Chunhui, Liang and Testart, Cecilia and Calder, Matt and Claffy, KC},
  booktitle = {ACM Internet Measurement Conference (IMC)},
  year = {2023}
}
```

## Generated

- **Date**: 2026-04-18 22:50:15
- **Generator**: BGPSentry Dataset Generator (Trace-Driven Edition)
- **Mode**: CAIDA Subgraph (stratified sampling, real RPKI, dynamic prefixes)

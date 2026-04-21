# BGP-Sentry Dataset Generation

## What This Project Does

This is the **dataset generation** side of BGP-Sentry. It uses BGPy (a BGP simulator) to generate realistic BGP observation datasets with labeled attacks, which are then fed into the BGP-Sentry-RS Rust simulation for blockchain consensus evaluation.

## Project Structure

```
bgpy_pkg/
├── step1_generate_dataset.py              # Main BGPy simulation — generates observations
├── step2_validate_dataset.ipynb           # Interactive validation (visual quality analysis in JupyterLab)
├── run_dataset_generation_validation_pipeline.sh  # Automated pipeline (runs everything)
├── pyproject.toml                         # Package config
├── README.md
├── CLAUDE.md                              # This file
├── scripts/
│   ├── extract_regional_topology.py       # Extracts topology from CAIDA source data
│   ├── inject_path_poisoning.py           # Injects 2-hop PATH_POISONING attacks
│   ├── inject_route_leak.py               # Injects 2-hop ROUTE_LEAK attacks
│   └── verify_dataset.py                  # 13-check automated verification
├── dataset/
│   ├── DATASET_METHODOLOGY.md             # How datasets are generated
│   ├── DATASET_REVISION.md                # Revision history
│   ├── REGIONAL_DATASET_METHODOLOGY.md    # Regional extraction methodology
│   ├── source_data/                       # Raw inputs (CAIDA + RPKI)
│   │   ├── downloaded_caida_as_relationships_20260401.txt
│   │   ├── downloaded_rpki_vrps_20260418.json
│   │   ├── computed_from_downloaded_rpki_vrps_unique_asns_20260418.json
│   │   └── README.md
│   ├── 904_afrinic_transit_mh/            # Topology input + generated output
│   │   ├── as_classification.json         # RPKI/non-RPKI labels (input)
│   │   ├── as_relationships.json          # Topology: customers/providers/peers (input)
│   │   ├── roa_database.json              # ROA entries for RPKI ASes (generated)
│   │   ├── observations/                  # Per-AS observation files (generated)
│   │   ├── ground_truth/                  # Attack labels (generated)
│   │   └── README.md
│   ├── 2030_arin_transit/
│   ├── 3152_lacnic_afrinic_transit/
│   └── 5008_lacnic_5plus_mh/
├── bgpy/                                  # Core BGPy engine (modified for BGP-Sentry)
│   └── simulation_framework/scenarios/custom_scenarios/pre_rov/
│       ├── bogon_injection.py             # Announces reserved/private prefixes
│       ├── route_flapping.py              # Rapid prefix oscillation
│       ├── path_poisoning.py              # Fabricated AS-path hops
│       ├── valley_free_route_leak.py      # Valley-free violation
│       ├── prefix_hijack.py               # Prefix hijack (same prefix, different origin)
│       └── subprefix_hijack.py            # Subprefix hijack (unused — replaced by prefix_hijack)
└── docs/                                  # (empty — documentation lives in dataset/)
```

## How to Generate Datasets

### With attacks (default):
```bash
python3 step1_generate_dataset.py \
    --from-topology dataset/904_afrinic_transit_mh/ \
    --output dataset \
    --timeline-duration 86400 \
    --target-rate 0.064 \
    --attacks-per-type 5 \
    --seed 42
```

### Without attacks (legitimate BGP only):
```bash
python3 step1_generate_dataset.py \
    --from-topology dataset/904_afrinic_transit_mh/ \
    --output dataset \
    --timeline-duration 86400 \
    --target-rate 0.064 \
    --no-attacks \
    --seed 42
```

### Post-injection (2-hop attacks) + verification:
```bash
python3 scripts/inject_path_poisoning.py all --dataset-root .
python3 scripts/inject_route_leak.py all --dataset-root .
python3 scripts/verify_dataset.py all --dataset-root .
```

### Key CLI flags:
- `--timeline-duration`: Simulation window in seconds (e.g. 43200=12h, 86400=24h)
- `--target-rate`: Target observation rate in ev/sec/node (auto-computes announces per AS)
- `--no-attacks`: Skip all attack injection (legitimate BGP only)
- `--attacks-per-type`: Number of attack instances per type (default: 5)
- `--seed`: Random seed for reproducibility

## 4 Regional Datasets

| Dataset | Region | ASes | RPKI | RPKI% |
|---|---|---|---|---|
| 904_afrinic_transit_mh | AFRINIC | 904 | 445 | 49.2% |
| 2030_arin_transit | ARIN | 2,030 | 1,371 | 67.5% |
| 3152_lacnic_afrinic_transit | LACNIC+AFRINIC | 3,152 | 1,930 | 61.2% |
| 5008_lacnic_5plus_mh | LACNIC | 5,008 | 2,671 | 53.3% |

Topologies extracted from real CAIDA AS-relationships (2022-01-01). RPKI rates from real rpki-client VRP snapshot. Not artificially set.

## 5 Attack Types

| # | Attack | Source | Min Hops | How Detected |
|---|---|---|---|---|
| 1 | PREFIX_HIJACK | BGPy simulation | 1 | Exact prefix matches ROA with different origin, or conflicts with knowledge base |
| 2 | BOGON_INJECTION | BGPy simulation | 1 | Prefix matches reserved IP range |
| 3 | ROUTE_FLAPPING | BGPy simulation | 1 | Same (prefix, origin) repeated 5+ times in 60s |
| 4 | PATH_POISONING | inject_path_poisoning.py | 2 | Consecutive AS pair with no CAIDA relationship |
| 5 | ROUTE_LEAK | inject_route_leak.py | 2 | Valley-free violation: provider/peer → leaker → provider/peer |

All 5 types are detectable at hop=2 in the BGP-Sentry-RS simulation.

**Attack ratio**: Capped below 2% of total observations (currently ~0.9%).

**Note**: Changed from SUBPREFIX_HIJACK to PREFIX_HIJACK. PREFIX_HIJACK is detectable both via ROA (for RPKI ASes) and via knowledge base conflict (for non-RPKI ASes).

## Prefix Assignment and ROA

### Two sources for prefix assignment:
| AS type | Prefix source | ROA exists? |
|---|---|---|
| **RPKI ASes** | Real VRP (rpki-client snapshot) — authorized prefix from ROA | **Yes** — from same VRP |
| **Non-RPKI ASes** | RouteViews (pyasn RIB dump) — what they actually announce | **No** |
| **Fallback** | Synthetic prefix (44.x.x.0/24 or 45.x.x.0/24) | Synthetic ROA for RPKI |

### ROA database flow:
```
dataset/source_data/downloaded_rpki_vrps_20260418.json (840K ROAs, real VRP snapshot)
    → step1_generate_dataset.py loads VRP, picks 1 prefix per RPKI AS
    → outputs dataset/<region>/roa_database.json (prefix → {authorized_as, max_length})
    → BGP-Sentry-RS loads this file for PREFIX_HIJACK detection
```

**Key**: RPKI AS's announced prefix = ROA-authorized prefix. Guaranteed match. Non-RPKI ASes have no ROA — detection uses knowledge base instead.

### Coverage:
- 100% of ASes get exactly 1 prefix (no silent nodes)
- 99.7%+ from real data (VRP or RouteViews), <0.3% synthetic fallback

## BGP Rate Model (from real data)

### Source: potaroo.net BGP Update Report (April 2026, AS6447)

| Metric | Value |
|---|---|
| Avg prefix updates/sec (single full-table peer) | **5.86** |
| Total prefixes in routing table | 1,093,630 |
| Active origin ASes | 40,429 (51.6% of 78,360 total) |
| Updates per active AS per day | **11.9** |
| Per-AS generation rate | **0.000138 ev/sec** (~1 update every 2 hours) |

### Scaling to our topologies:

Per-AS **generation rate is constant** (0.000138 ev/sec). **Observation rate scales with topology size.**

| Topology | Nodes | Observation rate (ev/sec/node) | Per-node generation rate |
|---|---|---|---|
| Real internet (78,360 ASes) | 78,360 | **5.86** | 0.000138 |
| 5008_lacnic | 5,008 | **0.37** | 0.000138 |
| 3152_lacnic_afrinic | 3,152 | **0.23** | 0.000138 |
| 2030_arin | 2,030 | **0.15** | 0.000138 |
| 904_afrinic | 904 | **0.064** | 0.000138 |

### To match real-internet observation rate in smaller topology:

Scale up generation rate: `generation = target_observation / (num_nodes × 0.92 reach)`

| Target observation rate | Gen rate (904 nodes) | Events/AS/day |
|---|---|---|
| 0.064 (natural for 904) | 0.000138 (real) | 11.9 |
| 0.5 (moderate) | 0.0006 | 51.8 |
| 1.0 | 0.0012 | 103.7 |
| 5.86 (real internet feel) | 0.007 | 604.8 |

Use `--target-rate` to set desired observation rate. The code auto-computes announces per AS.

## How the Simulation Works

### Phase 1: Legitimate Announcements
- Every AS announces its 1 prefix **2-4 times** over the simulation window
- Each announcement gets a Poisson-distributed timestamp (spread across full duration)
- Batched into groups of ~100 for BGPy propagation (implementation detail, invisible in output)
- BGPy Gao-Rexford model propagates each announcement through the topology
- Each node observes announcements from ~92% of other ASes
- If `--target-rate` is set, announces per AS is auto-computed to hit that rate

### Phase 2: Attack Injection (skipped with --no-attacks)
- 5 attack types × N rounds each
- Attacker is non-RPKI (no ROA = harder to trace)
- Timestamps spread uniformly across the window

### Phase 3: Post-Processing
1. **Convergence jitter**: per-hop log-normal delay (median 5.5s, max 20s/hop)
2. **Withdrawals**: 12% of prefixes get withdrawn (10-180s after announcement)
3. **Flapping oscillations**: 3-8 announce/withdraw cycles for flapping attacks
4. **Sort + dedup**: observations ordered by timestamp

### Timestamp consistency:
- Origin AS announces at time T
- Observer 1 hop away sees it at T + ~5.5s
- Observer 3 hops away sees it at T + ~16s
- Further nodes always see it later (jitter is additive per hop)

## Data Sources

| Component | Source | Type |
|---|---|---|
| AS topology | CAIDA AS-relationships (2022-01-01) | Real |
| RPKI status | rpki-client VRP snapshot (2026-04-18) | Real |
| Prefix assignment (RPKI) | rpki-client VRP — authorized ROA prefixes | Real |
| Prefix assignment (non-RPKI) | RouteViews/pyasn RIB dump | Real |
| ROA database | rpki-client VRP — filtered to topology ASes | Real |
| BGP propagation | BGPy Gao-Rexford model | Simulated |
| Attacks (1-3) | BGPy attack scenarios | Synthetic |
| Attacks (4-5) | inject_*.py scripts (2-hop) | Synthetic |

## Generated Output per Dataset

```
dataset/<region>/
├── as_classification.json     # RPKI/non-RPKI classification (input, preserved)
├── as_relationships.json      # Topology (input, preserved)
├── roa_database.json          # ROA entries: {prefix → {authorized_as, max_length}} (generated)
├── observations/              # Per-AS observation files (generated)
│   ├── AS174.json
│   ├── AS1299.json
│   └── ... (1 file per AS)
├── ground_truth/              # Attack labels (generated)
│   ├── ground_truth.csv
│   ├── ground_truth.json
│   └── as_classification.json
└── README.md                  # Auto-generated stats
```

## Connection to BGP-Sentry-RS

Generated datasets are consumed by the Rust simulation at `/data/anik/BGP-Sentry-RS/`.

### What Rust reads from each dataset:
- `as_relationships.json` — for ROUTE_LEAK and PATH_POISONING detection
- `roa_database.json` — for PREFIX_HIJACK detection (prefers dataset-local, falls back to `blockchain_data/state/`)
- `observations/AS*.json` — BGP events fed into virtual nodes
- `as_classification.json` — RPKI vs non-RPKI node roles

### Rust detection (6 detectors in `src/detection/mod.rs`):
1. **PREFIX_HIJACK** — exact prefix match in ROA with different origin (O(1) lookup)
2. **SUBPREFIX_HIJACK** — sub-prefix of ROA with different origin (kept for future use)
3. **BOGON_INJECTION** — prefix in reserved/bogon range
4. **ROUTE_FLAPPING** — sliding window frequency counter
5. **ROUTE_LEAK** — valley-free violation (needs AS-path ≥ 3 hops)
6. **PATH_POISONING** — consecutive AS pair with no CAIDA relationship

## Verification Checks (verify_dataset.py)
13 automated checks:
1. Observations per node
2. Attack ratio
3. Attack types present
4. Prefix lengths valid
5. RPKI sync
6. AS-path validity
7. Timestamp ordering
8. Propagation (multi-observer events)
9. Observers per event
10. Duplicates
11. Ground truth consistency
12. Topology files present
13. **Non-RPKI coverage** (target: ≥90%, currently 100%)

## Commands
- **Run tests**: `pytest bgpy/tests/`
- **Install**: `pip install -e .[test]`
- **Python env**: `source venv/bin/activate`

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
│   │   ├── as_classification.json
│   │   ├── as_relationships.json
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
│       ├── prefix_hijack.py               # Prefix hijack (from upstream BGPy)
│       └── subprefix_hijack.py            # Subprefix hijack (from upstream BGPy)
└── docs/                                  # (empty — documentation lives in dataset/)
```

## How to Generate Datasets

### Full pipeline (automated):
```bash
cd /data/anik/bgpy_pkg
bash run_dataset_generation_validation_pipeline.sh
```

### Step by step:
```bash
# Step 1: BGPy simulation (generates observations + ground truth)
python3 step1_generate_dataset.py \
    --from-topology dataset/904_afrinic_transit_mh/ \
    --output dataset \
    --timeline-duration 43200 \
    --legitimate-scenarios 80 \
    --attacks-per-type 2 \
    --seed 42

# Step 1b: Inject 2-hop attacks
python3 scripts/inject_path_poisoning.py all --dataset-root .
python3 scripts/inject_route_leak.py all --dataset-root .

# Step 1c: Verify
python3 scripts/verify_dataset.py all --dataset-root .

# Step 2: Visual quality check (open in JupyterLab)
jupyter lab step2_validate_dataset.ipynb
```

## 4 Regional Datasets

| Dataset | Region | ASes | RPKI | RPKI% |
|---|---|---|---|---|
| 904_afrinic_transit_mh | AFRINIC | 897 | 445 | 49.6% |
| 2030_arin_transit | ARIN | 2,020 | 1,371 | 67.9% |
| 3152_lacnic_afrinic_transit | LACNIC+AFRINIC | 3,104 | 1,930 | 62.2% |
| 5008_lacnic_5plus_mh | LACNIC | 4,997 | 2,671 | 53.5% |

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

## Data Sources

| Component | Source | Type |
|---|---|---|
| AS topology | CAIDA AS-relationships (2022-01-01) | Real |
| RPKI status | rpki-client VRP snapshot (2026-04-18) | Real |
| Prefix assignment | RouteViews/pyasn RIB dump | Real |
| BGP propagation | BGPy Gao-Rexford model | Simulated |
| Attacks (1-3) | BGPy attack scenarios | Synthetic |
| Attacks (4-5) | inject_*.py scripts | Synthetic |

**Important**: Prefix assignment uses RouteViews (what ASes actually announce), NOT the ROA database. Detection uses ROA. These are intentionally different — mirrors real-world RPKI gap.

## Modifications to Core BGPy

Custom attack scenarios added in `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/`:
- `bogon_injection.py` — announces reserved/private prefixes
- `route_flapping.py` — rapid prefix oscillation
- `path_poisoning.py` — fabricated AS-path hops
- `valley_free_route_leak.py` — valley-free violation

Timestamp support added in `bgpy/shared/enums.py` — `Timestamps` class for realistic Unix timestamps.

## Changes Needed (TODO)

### 1. Non-RPKI Coverage
**Problem**: Only 2-10% of non-RPKI ASes have announcements. 90-98% are invisible to the rating system.
**Fix**: Every AS in the topology must get at least 1 RouteViews prefix. 98% of missing ASes DO have IPv4 prefixes in RouteViews — the generation script just skips them.
**Where**: `step1_generate_dataset.py` → `generate_real_prefix_assignments()` function
**Config**: 5 events per new non-RPKI AS. Rate increase: only 4-9% (1.4-1.7x RIPE RIS target).

### 2. RPKI Announcement Volume
**Problem**: RPKI-origin announcements are 50-70% of all observations. Non-RPKI should have more presence.
**Fix**: Reduce RPKI announcement volume or rebalance. Exact approach TBD.

### 3. Design Change — RPKI Voting (Rust side, not here)
Previously RPKI-origin announcements bypassed consensus (direct commit to blockchain).
New design: ALL announcements go through consensus voting. When voting, peers check BOTH their observation knowledge base AND the ROA database. This is being implemented in BGP-Sentry-RS.

## Per-Node Event Rate Target
- RIPE RIS 2022 baseline: ~0.005 events/sec/validator
- Current datasets: 0.006-0.007 ev/sec (1.2-1.4x target) — acceptable
- With full non-RPKI coverage: 0.007-0.008 ev/sec (1.4-1.7x target) — still acceptable
- Keep SIM_DURATION=43200 (12h) for all datasets (same scale for comparison)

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
13. **Non-RPKI coverage** (target: ≥90%, currently WARN at 2-10%)

## Connection to BGP-Sentry-RS

Generated datasets are consumed by the Rust simulation at `/data/anik/BGP-Sentry-RS/`.
The symlink `BGP-Sentry-RS/dataset` points to the dataset folder.
After generating here, update the symlink to point to `bgpy_pkg/dataset/`.

## Commands
- **Run tests**: `pytest bgpy/tests/`
- **Install**: `pip install -e .[test]`
- **Python env**: `source venv/bin/activate`

# BGP-Sentry Dataset Generation (BGPy)

Generates realistic BGP observation datasets with labeled attacks for the BGP-Sentry-RS blockchain consensus simulation.

See [CLAUDE.md](CLAUDE.md) for full documentation.

## Quick Start

```bash
source venv/bin/activate
./generate_all_datasets.sh
```

## Dataset Generation Plan

| # | Topology | ASes | Target Rate | Attacks |
|---|---|---|---|---|
| 1 | 904_afrinic_transit_mh | 904 | 0.064 ev/sec/node | No |
| 2 | 2030_arin_transit | 2,030 | 0.15 ev/sec/node | No |
| 3 | 3152_lacnic_afrinic_transit | 3,152 | 0.23 ev/sec/node | No |
| 4 | 5008_lacnic_5plus_mh | 5,008 | 0.37 ev/sec/node | Yes (5 per type) |

- First 3 topologies: legitimate BGP only (`--no-attacks`)
- Last topology (largest): full attack injection (5 attack types x 5 instances + 2-hop post-injection)
- All use 24h simulation window, seed 42

## Individual Scripts

Per-topology scripts are also available if you need to regenerate a single dataset:

```bash
./generate_904_afrinic.sh
./generate_2030_arin.sh
./generate_3152_lacnic_afrinic.sh
./generate_5008_lacnic.sh
```

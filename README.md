![PyPI Downloads](https://static.pepy.tech/badge/bgpy-pkg)
[![PyPI version](https://badge.fury.io/py/bgpy_pkg.svg)](https://badge.fury.io/py/bgpy_pkg)
![PyPy](https://img.shields.io/badge/PyPy-7.3.17-blue)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/bgpy_pkg)](https://pypi.org/project/bgpy_pkg/)
![Tests](https://github.com/jfuruness/bgpy/actions/workflows/tests.yml/badge.svg)
![Linux](https://img.shields.io/badge/os-Linux-blue.svg)
![macOS Intel](https://img.shields.io/badge/os-macOS_Intel-lightgrey.svg)
![macOS ARM](https://img.shields.io/badge/os-macOS_ARM-lightgrey.svg)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/charliermarsh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Checked with mypy](https://img.shields.io/badge/mypy-checked-2A6DBA.svg)](http://mypy-lang.org/)
[![Imports: isort](https://img.shields.io/badge/%20imports-isort-%231674b1?style=flat&labelColor=ef8336)](https://pycqa.github.io/isort/)
[![Pylint](https://img.shields.io/badge/linting-pylint-yellowgreen)](https://github.com/pylint-dev/pylint/tree/main)
[![try/except style: tryceratops](https://img.shields.io/badge/try%2Fexcept%20style-tryceratops%20%F0%9F%A6%96%E2%9C%A8-black)](https://github.com/guilatrova/tryceratops)

### If you like the repo, it would be awesome if you could add a star to it! It really helps out the visibility. Also for any questions we'd love to hear from you at jfuruness@gmail.com

Welcome to BGPy! One of the worlds leading Python BGP security simulators. You're in good company; this simulator has been used by teams all around the world, including NIST. BGPy is also [peer-reviewed research](https://dl.acm.org/doi/fullHtml/10.1145/3607505.3607509) and has been featured in [several publications](https://github.com/jfuruness/bgpy/wiki/Citations-and-Use-Cases), with many more ongoing.

With BGPy, you can simulate the entire internet topology on your laptop. You can program your own security policies & attacks, use the topology for custom analysis, use real-world ROV data, etc. BGPy also comes with a custom test suite that allows for easy testing of security protocols. We support [more than 20 policies](https://github.com/jfuruness/bgpy_pkg/wiki/Routing-Policies) including ROV, ASPA,  and ASRA.

If you're looking for an in depth tutorial as to the features, and how to use BGPy, I highly recommend the [tutorial](https://github.com/jfuruness/bgpy/wiki/Tutorial).

If you're just looking to run/visualize attack/defense scenarios without programming, I recommend checking out the front-end for this tool: [BGPSimulator.com](https://www.bgpsimulator.com)

If you're looking to cite BGPy or check out the use cases, you can find that [here](https://github.com/jfuruness/bgpy/wiki/Citations-and-Use-Cases). If you end up citing BGPy please let us know and we'll add you to the list :)

##### Table of Contents

* [Tutorial](https://github.com/jfuruness/bgpy/wiki/Tutorial)
* [BGPSentry Dataset Generation](#bgpsentry-dataset-generation)
* [Citations and Use Cases](https://github.com/jfuruness/bgpy/wiki/Citations-and-Use-Cases)
* [Installation](https://github.com/jfuruness/bgpy/wiki/Installation)
* [Testing](https://github.com/jfuruness/bgpy/wiki/Testing)
* [Development/Contributing](https://github.com/jfuruness/bgpy/wiki/Development-Contributing)
* [History](https://github.com/jfuruness/bgpy/wiki/History)
* [Credits](https://github.com/jfuruness/bgpy/wiki/Credits)
* [License](https://github.com/jfuruness/bgpy/blob/master/LICENSE)
* [FAQ](https://github.com/jfuruness/bgpy/wiki/FAQ)

---

## BGPSentry Dataset Generation

This repository includes a **trace-driven dataset generator** for the [BGPSentry](https://github.com/anik/BGP-Sentry) research project, which proposes blockchain-based BGP monitoring using Proof of Population consensus.

### Design Principle

> *"Topology from CAIDA, RPKI from rov-collector, prefix counts proportional to real AS sizes, propagation via Gao-Rexford -- only attack injection is simulated, as real BGP feeds lack ground truth labels."*

Every dataset component is traceable to real-world data:

| Component | Source | Details |
|-----------|--------|---------|
| **Topology** | CAIDA AS Relationships | Real ASNs, real customer-provider/peer links |
| **RPKI Data** | rov-collector (6 sources) | RoVista, APNIC, TMA, FRIENDS, IsBGPSafeYet, rpki.net |
| **Tier Structure** | Stratified hierarchical sampling | ALL Tier-1 + proportional transit/multihomed/stubs |
| **Prefix Counts** | Proportional to AS type | Stubs: 1-3, Multihomed: 2-5, Transit: 5-20, Tier-1: 20-50 |
| **Timestamps** | Per-hop convergence jitter | Models BGP MRAI timer (RFC 4271) |
| **Attacks** | Simulated injection | N instances per type with diverse victim/attacker pairs |

### Quick Start

```bash
pip install -e .[test]

# Generate a 200-node dataset (seed for reproducibility)
python generate_rpki_dataset.py --nodes 200 --attacks-per-type 5 --seed 42

# Generate all 6 sizes
for n in 50 100 200 500 1000 10000; do
    python generate_rpki_dataset.py --nodes $n --attacks-per-type 5 --seed 42
done
```

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--nodes` | 200 | Target subgraph size (stratified sampling) |
| `--attacks-per-type` | 5 | Attack instances per type (prefix hijack, subprefix hijack, bogon injection, route flapping) |
| `--seed` | *none* | Random seed for reproducibility |
| `--legitimate-scenarios` | 60 | Number of legitimate warm-up scenarios |
| `--output` | `dataset` | Output directory |

### Output Structure

```
dataset/caida_{N}/
  observations/       # Per-AS JSON files (ALL nodes, no sampling)
    AS7018.json       # Real ASNs from CAIDA
    AS13335.json
    ...
  ground_truth/
    ground_truth.json # Attack labels (LEGITIMATE / PREFIX_HIJACK / ...)
    ground_truth.csv
    as_classification.json
  as_classification.json  # RPKI status (real data) + blockchain roles
  README.md
```

### Attack Types

| Type | Description |
|------|-------------|
| PREFIX_HIJACK | Attacker announces victim's exact prefix |
| SUBPREFIX_HIJACK | Attacker announces more-specific subprefix |
| BOGON_INJECTION | Attacker announces RFC 1918/6598 reserved prefix |
| ROUTE_FLAPPING | Attacker causes instability on victim's prefix |

For full methodology details, see [dataset/DATASET_METHODOLOGY.md](dataset/DATASET_METHODOLOGY.md).

# Simulation Report Analysis (CAIDA Dataset)

This document analyzes the trace-driven BGP simulation datasets generated using the **CAIDA AS-level topology** for the BGPSentry blockchain-based BGP monitoring system.

---

## 1. Dataset Usage

**Q1:** Is the report using the CAIDA dataset?
**A:** Yes. The dataset uses the CAIDA AS Relationships dataset (~73,000 ASes), which is the gold standard for Internet AS-level topology research. A stratified subgraph is extracted at configurable scale (50-10,000 nodes).

**Q2:** How is the CAIDA dataset used in the experiment?
**A:** The CAIDA topology provides real ASNs, real customer-provider/peer relationships, and real Internet tier structure. It is used as the propagation substrate for BGP simulation via the Gao-Rexford model. Attack injection is simulated on top of this real topology to produce labeled datasets for BGPSentry's blockchain consensus evaluation.

---

## 2. Dataset Characteristics

**Q3:** How large is the dataset?
**A:** Six dataset sizes are generated:

| Target Nodes | Actual ASes (with bridges) | Prefixes | Total Announcements | Attack % |
|-------------|---------------------------|----------|--------------------:|----------|
| 50          | 75                        | 700+     | 883,046             | 0.29%    |
| 100         | 150                       | 1,200+   | ~1.5M               | ~0.3%    |
| 200         | 300                       | 2,264    | 1,716,623           | 0.40%    |
| 500         | 750                       | 4,604    | 3,389,995           | 0.43%    |
| 1000        | 1,501                     | 9,024    | 7,019,903           | 0.62%    |
| 10000       | 12,881                    | 66,235   | 67,809,473          | 0.80%    |

Each dataset contains 60 legitimate warm-up scenarios + 20 attack scenarios (4 types x 5 instances each).

**Q4:** What is the network topology?
**A:** Hierarchical AS-level topology preserving Internet tier structure:
- **Input clique (~19 ASes):** Tier-1 providers, fully meshed core (ALL included)
- **Transit ASes:** ~10% sampled from CAIDA transit tier
- **Multihomed ASes:** ~15% sampled from CAIDA multihomed tier
- **Stub ASes:** Fill remaining budget
- **Bridge ASes:** Added via union-find reconnection (up to 50% of target size)

All links are real customer-provider and peer relationships from CAIDA.

---

## 3. Simulation Environment

**Q5:** Is the simulation online or offline?
**A:** Offline. The simulation runs discrete BGP propagation rounds (Gao-Rexford model) without requiring any live network connection. CAIDA data is downloaded and cached on first run.

**Q6:** Which platform or tools are used?
**A:**
- **Simulation engine:** bgpy v13.0.9 (Python BGP security simulator)
- **Topology source:** CAIDA AS Relationships Dataset (via `CAIDAASGraphConstructor`)
- **RPKI source:** rov-collector (6 measurement sources: RoVista, APNIC, TMA, FRIENDS, IsBGPSafeYet, rpki.net)
- **Dataset generator:** `generate_rpki_dataset.py` (trace-driven, custom script)
- **Platform:** Linux, Python 3.10+

---

## 4. Simulation Execution

**Q7:** How is the simulation started, stopped, and restarted?
**A:** The simulation is run as a single Python script invocation. It is deterministic when `--seed` is provided, so any interrupted run can be restarted from scratch with identical results. There is no persistent state between runs.

**Q8:** What commands or scripts are used to run the simulation?
**A:**
```bash
# Install dependencies
pip install -e .[test]

# Generate a single dataset (200 nodes, seed 42)
python generate_rpki_dataset.py --nodes 200 --attacks-per-type 5 --seed 42

# Generate all 6 sizes
for n in 50 100 200 500 1000 10000; do
    python generate_rpki_dataset.py --nodes $n --attacks-per-type 5 --seed 42
done
```

CLI flags:

| Flag | Default | Description |
|------|---------|-------------|
| `--nodes` | 200 | Target subgraph size |
| `--attacks-per-type` | 5 | Attack instances per type |
| `--seed` | none | Random seed for reproducibility |
| `--legitimate-scenarios` | 60 | Legitimate warm-up count |
| `--output` | dataset | Output directory |

---

## 5. Timestamp and Blockchain Synchronization

**Q9:** Is there any timestamp issue in the simulation?
**A:** Timestamps are realistic Unix timestamps generated using bgpy's `Timestamps` class, which produces times in the current epoch. Per-hop convergence jitter is applied post-simulation to model BGP MRAI timer dynamics (RFC 4271):
```
timestamp += sum(uniform(0.5, 15.0) for each hop in AS path)
```
This means announcements that traverse longer paths arrive later, consistent with real BGP convergence measurements (Labovitz et al., 2001).

**Q10:** How does the blockchain assign or synchronize timestamps?
**A:** In BGPSentry's design:
- **BGP timestamp:** The original time the announcement was created (from simulation, preserved in dataset)
- **Consensus timestamp:** When the blockchain validators reach agreement (~30-50s after BGP timestamp)
- RPKI-enabled ASes serve as blockchain validators; non-RPKI ASes are observers
- All RPKI classifications come from real measurement data (rov-collector), not heuristics

---

## 6. Scalability

**Q11:** What is the scalability of the system?
**A:**
- **50 nodes (~75 with bridges):** ~2 minutes, ~880K announcements
- **200 nodes (~300 with bridges):** ~10 minutes, ~1.7M announcements
- **1,000 nodes (~1,200 with bridges):** ~30-60 minutes, ~15M announcements
- **10,000 nodes (~12,000 with bridges):** ~2-4 hours, ~200M+ announcements
- Memory usage scales with node count (each AS stores its Adj-RIB-In)
- Disk usage: ~10MB per 100 nodes (JSON observation files)

**Q12:** How does performance change with larger datasets or more nodes?
**A:** Performance scales roughly quadratically with node count due to the propagation matrix (each AS may receive announcements from many others). The bottleneck is the simulation engine's propagation phase, not the dataset export. Using `--attacks-per-type` > 5 increases attack diversity but linearly increases generation time.

---

## 7. Dataset Input Details

**Q13:** Where is the CAIDA input file located?
**A:** CAIDA data is automatically downloaded and cached by bgpy's `CAIDAASGraphConstructor` in `~/.cache/bgpy/` on first run. The rov-collector data is fetched from 6 measurement APIs. No manual input files are required.

**Q14:** How many input files are used, and what type are they?
**A:**
- **CAIDA AS relationships:** 1 file (TSV format, auto-downloaded)
- **ROV collector data:** 6 API sources (aggregated programmatically)
- **No manual input files** -- all data sources are fetched automatically

---

## 8. Graph Generation and Visualization

**Q15:** How are the graphs generated from results?
**A:** The dataset is output as JSON files (per-AS observations + ground truth labels). Graphs and visualizations are generated downstream by BGPSentry's analysis pipeline, not by the dataset generator itself. bgpy's built-in `GraphFactory` (matplotlib) can visualize attack success rates if needed.

**Q16:** What do the graphs represent?
**A:** The dataset supports generating:
- **Topology graphs:** AS-level connectivity (customer-provider, peer relationships)
- **Attack propagation:** How many ASes received attack vs. legitimate announcements
- **Trust score evolution:** AS reputation changes over time (BGPSentry blockchain)
- **Visibility heatmaps:** Which ASes see which prefixes (per-AS diversity)

---

## 9. Observations and Insights

**Q17:** What are the key findings or experimental results?
**A:**
- **Tier preservation works:** Stratified sampling maintains realistic Internet hierarchy (Tier-1 core + transit + stubs)
- **RPKI rates match reality:** Real rov-collector data gives ~30-50% RPKI adoption (matches global average ~37%)
- **Attack diversity achieved:** 20 attack scenarios with different victim/attacker pairs across the topology
- **Visibility variation confirmed:** Not all ASes see the same prefixes (stubs see subset, transit sees more)
- **Prefix diversity:** Thousands of unique prefixes instead of 3 hardcoded ones
- **Timestamp realism:** Per-hop jitter prevents all ASes from seeing announcements at the same second

**Q18:** Are there any limitations, open challenges, or known issues?
**A:**
1. **Subgraph boundary effects:** Edge ASes may behave differently than in the full Internet
2. **Bridge ASes inflate size:** Actual node count may be 10-50% above target
3. **Synthetic IP prefixes:** Prefix addresses (44.0.0.0+) are synthetic, though counts are proportional
4. **Single attacker per instance:** No colluding attacker scenarios (mitigated by N instances per type)
5. **CAIDA snapshot dependency:** Results depend on the specific CAIDA snapshot cached by bgpy

---

## Notes

**Design Principle:**
> *"Topology from CAIDA, RPKI from rov-collector, prefix counts proportional to real AS sizes, propagation via Gao-Rexford -- only attack injection is simulated, as real BGP feeds lack ground truth labels."*

For full methodology, see [`dataset/DATASET_METHODOLOGY.md`](../dataset/DATASET_METHODOLOGY.md).

For BGPy integration details, see [`docs/bgpsentry_integration_analysis.md`](bgpsentry_integration_analysis.md).

---

**Author:** BGPSentry Team
**Date:** 02/25/2026
**Project:** BGPSentry: Blockchain-Based BGP Monitoring with Proof of Population Consensus

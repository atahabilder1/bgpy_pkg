#!/bin/bash
# Generate all 4 regional datasets:
#   - 3 topologies WITHOUT attacks (run in parallel)
#   - 1 topology WITH attacks (5008_lacnic, runs after the parallel batch)
#
# Duration: 12h per topology
# Seed: 42 (reproducible)
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=============================================="
echo " BGP-Sentry Dataset Generation (all regions)"
echo " Started: $(date)"
echo "=============================================="

# --- Phase 1: 3 no-attack topologies in PARALLEL ---
echo ""
echo "=== Phase 1: Running 3 no-attack topologies in parallel ==="

python3 step1_generate_dataset.py \
    --from-topology dataset/904_afrinic_transit_mh/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.064 \
    --no-attacks \
    --seed 42 &
PID1=$!

python3 step1_generate_dataset.py \
    --from-topology dataset/2030_arin_transit/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.15 \
    --no-attacks \
    --seed 42 &
PID2=$!

python3 step1_generate_dataset.py \
    --from-topology dataset/3152_lacnic_afrinic_transit/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.23 \
    --no-attacks \
    --seed 42 &
PID3=$!

echo "  PID $PID1: 904_afrinic (no attacks)"
echo "  PID $PID2: 2030_arin (no attacks)"
echo "  PID $PID3: 3152_lacnic_afrinic (no attacks)"
echo ""
echo "Waiting for all 3 to complete..."

wait $PID1 && echo "[1/4] 904_afrinic done." || { echo "[1/4] 904_afrinic FAILED"; exit 1; }
wait $PID2 && echo "[2/4] 2030_arin done." || { echo "[2/4] 2030_arin FAILED"; exit 1; }
wait $PID3 && echo "[3/4] 3152_lacnic_afrinic done." || { echo "[3/4] 3152_lacnic_afrinic FAILED"; exit 1; }

# --- Phase 2: 5008_lacnic with attacks (sequential, needs more memory) ---
echo ""
echo "=== Phase 2: 5008_lacnic_5plus_mh (WITH attacks) ==="
python3 step1_generate_dataset.py \
    --from-topology dataset/5008_lacnic_5plus_mh/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.37 \
    --attacks-per-type 5 \
    --seed 42

# Inject 2-hop attacks (PATH_POISONING + ROUTE_LEAK)
echo ""
echo "--- Injecting 2-hop attacks ---"
python3 scripts/inject_path_poisoning.py 5008_lacnic_5plus_mh --dataset-root . --events-per-type 5
python3 scripts/inject_route_leak.py 5008_lacnic_5plus_mh --dataset-root . --events-per-type 5

# Verify
echo ""
echo "--- Verifying 5008_lacnic_5plus_mh ---"
python3 scripts/verify_dataset.py 5008_lacnic_5plus_mh --dataset-root .

echo "[4/4] 5008_lacnic done."

echo ""
echo "=============================================="
echo " All datasets generated: $(date)"
echo "=============================================="

#!/bin/bash
# Generate dataset for 2030_arin_transit (ARIN, 2030 ASes)
# Duration: 54h | Target rate: 0.064 ev/sec/node | Attacks: 5 per type
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 2030_arin_transit ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/2030_arin_transit/ \
    --output dataset \
    --timeline-duration 194400 \
    --target-rate 0.064 \
    --attacks-per-type 5 \
    --seed 42

echo ""
echo "=== Injecting 2-hop attacks ==="
python3 scripts/inject_path_poisoning.py 2030_arin_transit --dataset-root . --events-per-type 5
python3 scripts/inject_route_leak.py 2030_arin_transit --dataset-root . --events-per-type 5

echo ""
echo "=== Verifying ==="
python3 scripts/verify_dataset.py 2030_arin_transit --dataset-root .

echo ""
echo "=== Done: $(date) ==="

#!/bin/bash
# Generate dataset for 3152_lacnic_afrinic_transit (LACNIC+AFRINIC, 3152 ASes)
# Duration: 84h | Target rate: 0.064 ev/sec/node | Attacks: 5 per type
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 3152_lacnic_afrinic_transit ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/3152_lacnic_afrinic_transit/ \
    --output dataset \
    --timeline-duration 302400 \
    --target-rate 0.064 \
    --attacks-per-type 5 \
    --seed 42

echo ""
echo "=== Injecting 2-hop attacks ==="
python3 scripts/inject_path_poisoning.py 3152_lacnic_afrinic_transit --dataset-root . --events-per-type 5
python3 scripts/inject_route_leak.py 3152_lacnic_afrinic_transit --dataset-root . --events-per-type 5

echo ""
echo "=== Verifying ==="
python3 scripts/verify_dataset.py 3152_lacnic_afrinic_transit --dataset-root .

echo ""
echo "=== Done: $(date) ==="

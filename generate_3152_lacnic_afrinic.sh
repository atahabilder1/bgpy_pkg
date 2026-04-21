#!/bin/bash
# Generate dataset for 3152_lacnic_afrinic_transit (LACNIC+AFRINIC, 3152 ASes)
# Duration: 12h | Target rate: 0.23 ev/sec/node | No attacks
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 3152_lacnic_afrinic_transit (no attacks) ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/3152_lacnic_afrinic_transit/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.23 \
    --no-attacks \
    --seed 42

echo ""
echo "=== Done: $(date) ==="

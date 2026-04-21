#!/bin/bash
# Generate dataset for 2030_arin_transit (ARIN, 2030 ASes)
# Duration: 12h | Target rate: 0.15 ev/sec/node | No attacks
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 2030_arin_transit (no attacks) ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/2030_arin_transit/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.15 \
    --no-attacks \
    --seed 42

echo ""
echo "=== Done: $(date) ==="

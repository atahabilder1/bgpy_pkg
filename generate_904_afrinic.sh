#!/bin/bash
# Generate dataset for 904_afrinic_transit_mh (AFRINIC, 904 ASes)
# Duration: 12h | Target rate: 0.064 ev/sec/node | No attacks
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 904_afrinic_transit_mh (no attacks) ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/904_afrinic_transit_mh/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.064 \
    --no-attacks \
    --seed 42

echo ""
echo "=== Done: $(date) ==="

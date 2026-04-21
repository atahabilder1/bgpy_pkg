#!/bin/bash
# Generate dataset for 5008_lacnic_5plus_mh (LACNIC, 5008 ASes)
# Duration: 12h | Target rate: 0.37 ev/sec/node | With attacks (5 per type)
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 5008_lacnic_5plus_mh (WITH attacks) ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/5008_lacnic_5plus_mh/ \
    --output dataset \
    --timeline-duration 43200 \
    --target-rate 0.37 \
    --attacks-per-type 5 \
    --seed 42

echo ""
echo "=== Injecting 2-hop attacks ==="
python3 scripts/inject_path_poisoning.py 5008_lacnic_5plus_mh --dataset-root . --events-per-type 5
python3 scripts/inject_route_leak.py 5008_lacnic_5plus_mh --dataset-root . --events-per-type 5

echo ""
echo "=== Verifying ==="
python3 scripts/verify_dataset.py 5008_lacnic_5plus_mh --dataset-root .

echo ""
echo "=== Done: $(date) ==="

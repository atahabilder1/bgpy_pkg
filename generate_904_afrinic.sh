#!/bin/bash
# Generate dataset for 904_afrinic_transit_mh (AFRINIC, 904 ASes)
# Duration: 24h | Target rate: 0.064 ev/sec/node | Attacks: 5 per type
set -e
cd "$(dirname "$0")"
source venv/bin/activate

echo "=== Generating 904_afrinic_transit_mh ==="
echo "Started: $(date)"

python3 step1_generate_dataset.py \
    --from-topology dataset/904_afrinic_transit_mh/ \
    --output dataset \
    --timeline-duration 86400 \
    --target-rate 0.064 \
    --attacks-per-type 5 \
    --seed 42

echo ""
echo "=== Injecting 2-hop attacks ==="
python3 scripts/inject_path_poisoning.py 904_afrinic_transit_mh --dataset-root . --events-per-type 5
python3 scripts/inject_route_leak.py 904_afrinic_transit_mh --dataset-root . --events-per-type 5

echo ""
echo "=== Verifying ==="
python3 scripts/verify_dataset.py 904_afrinic_transit_mh --dataset-root .

echo ""
echo "=== Done: $(date) ==="

#!/bin/bash
# =============================================================================
# BGPSentry Dataset Generation Pipeline
# =============================================================================
#
# Generates all 4 regional datasets from scratch using BGPy simulation,
# then injects 2-hop PATH_POISONING and ROUTE_LEAK attack events.
#
# All 5 attack types are detectable at hop=2:
#   1. BOGON_INJECTION     — from BGPy (prefix-based, any hop)
#   2. SUBPREFIX_HIJACK    — from BGPy (prefix-based, any hop)
#   3. ROUTE_FLAPPING      — from BGPy (frequency-based, any hop)
#   4. PATH_POISONING      — injected 2-hop (path-based, needs hop>=2)
#   5. ROUTE_LEAK          — injected 2-hop (path-based, needs hop>=2)
#
# Usage:
#   cd /data/anik/bgpy_pkg
#   bash run_dataset_pipeline.sh
#
# Or in tmux:
#   tmux new -s dataset_gen 'cd /data/anik/bgpy_pkg && bash run_dataset_pipeline.sh'
#
# =============================================================================

set -e

BGPY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATASET_ROOT="$BGPY_ROOT"
DATASET_DIR="$BGPY_ROOT/dataset"

cd "$BGPY_ROOT"

DATASETS=(
    "904_afrinic_transit_mh"
    "2030_arin_transit"
    "3152_lacnic_afrinic_transit"
    "5008_lacnic_5plus_mh"
)

echo "============================================================"
echo "  BGPSentry Dataset Generation Pipeline"
echo "  BGPy root:    $BGPY_ROOT"
echo "  Dataset root: $DATASET_ROOT"
echo "  Datasets:     ${#DATASETS[@]}"
echo "  Started:      $(date)"
echo "============================================================"
echo ""

# ── Step 1: Generate base datasets using BGPy ─────────────────────
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  STEP 1: BGPy Simulation (BOGON + SUBPREFIX + FLAPPING)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

for d in "${DATASETS[@]}"; do
    # Extract the topology name (strip the leading number_)
    TOPO_NAME="${d#*_}"

    echo ""
    echo "  ── Generating: $d"
    echo "     Started: $(date)"

    python3 step1_generate_dataset.py \
        --from-topology "$DATASET_DIR/$d/" \
        --output "$DATASET_DIR" \
        --timeline-duration 43200 \
        --legitimate-scenarios 80 \
        --attacks-per-type 2 \
        --victims-per-scenario 1 \
        --prefixes-per-victim 1 \
        --seed 42

    echo "     Finished: $(date)"
done

echo ""

# ── Step 2: Inject 2-hop PATH_POISONING ───────────────────────────
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  STEP 2: Inject 2-hop PATH_POISONING"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
python3 scripts/inject_path_poisoning.py all --dataset-root "$DATASET_ROOT"

echo ""

# ── Step 3: Inject 2-hop ROUTE_LEAK ───────────────────────────────
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  STEP 3: Inject 2-hop ROUTE_LEAK"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
python3 scripts/inject_route_leak.py all --dataset-root "$DATASET_ROOT"

echo ""

# ── Step 4: Verify all datasets ───────────────────────────────────
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  STEP 4: Verify Datasets"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
python3 scripts/verify_dataset.py all --dataset-root "$DATASET_ROOT"

echo ""
echo "============================================================"
echo "  PIPELINE COMPLETE: $(date)"
echo ""
echo "  Datasets at: $DATASET_DIR"
echo "  Attack types: BOGON_INJECTION, SUBPREFIX_HIJACK,"
echo "                ROUTE_FLAPPING, PATH_POISONING, ROUTE_LEAK"
echo "  All detectable at hop=2"
echo "============================================================"

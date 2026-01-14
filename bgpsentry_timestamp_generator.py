#!/usr/bin/env python3
"""
BGPSentry Timestamp Generator

Assigns realistic Unix timestamps to BGP announcements from BGPy simulations.
Simple, non-intrusive - works with any BGPy scenario.

Usage:
    from bgpsentry_timestamp_generator import add_realistic_timestamps

    # Run normal BGPy simulation
    scenario = PrefixHijack(...)

    # Add realistic timestamps to announcements
    timestamped_announcements = add_realistic_timestamps(
        scenario.announcements,
        scenario.attacker_asns,
        scenario.victim_asns
    )
"""

import time
import random
from typing import Dict, List, FrozenSet
from datetime import datetime
from dataclasses import replace

from bgpy.simulation_engine import Announcement


def add_realistic_timestamps(
    announcements: tuple[Announcement, ...],
    attacker_asns: FrozenSet[int],
    victim_asns: FrozenSet[int],
    base_timestamp: int | None = None,
    victim_delay_range: tuple[int, int] = (0, 300),      # 0-5 minutes
    attacker_delay_range: tuple[int, int] = (300, 1800), # 5-30 minutes
    other_delay_range: tuple[int, int] = (0, 600),       # 0-10 minutes
) -> tuple[Announcement, ...]:
    """
    Assign realistic Unix timestamps to BGP announcements

    Args:
        announcements: Tuple of BGPy announcements
        attacker_asns: Set of attacker ASNs
        victim_asns: Set of victim ASNs
        base_timestamp: Starting Unix timestamp (default: current time)
        victim_delay_range: (min, max) seconds for victim announcements
        attacker_delay_range: (min, max) seconds for attacker announcements
        other_delay_range: (min, max) seconds for other announcements

    Returns:
        Tuple of announcements with realistic timestamps
    """
    if base_timestamp is None:
        base_timestamp = int(time.time())

    timestamped = []

    for ann in announcements:
        origin = ann.origin

        # Determine timestamp based on origin type
        if origin in victim_asns:
            # Victim announces early (legitimate route establishment)
            delay = random.randint(*victim_delay_range)
        elif origin in attacker_asns:
            # Attacker announces later (hijack happens after victim)
            delay = random.randint(*attacker_delay_range)
        else:
            # Other ASes announce at various times
            delay = random.randint(*other_delay_range)

        timestamp = base_timestamp + delay

        # Create new announcement with timestamp
        new_ann = replace(ann, timestamp=timestamp)
        timestamped.append(new_ann)

    return tuple(timestamped)


def export_announcements_for_bgpsentry(
    announcements: tuple[Announcement, ...],
    attacker_asns: FrozenSet[int],
    victim_asns: FrozenSet[int],
    rpki_nodes: FrozenSet[int] | None = None,
) -> List[Dict]:
    """
    Export announcements in BGPSentry-compatible format

    Args:
        announcements: Tuple of BGPy announcements with timestamps
        attacker_asns: Set of attacker ASNs
        victim_asns: Set of victim ASNs
        rpki_nodes: Set of RPKI node ASNs (optional)

    Returns:
        List of announcement dicts ready for BGPSentry processing
    """
    exported = []

    for ann in announcements:
        origin = ann.origin

        # Determine origin type
        if origin in attacker_asns:
            origin_type = "ATTACKER"
            is_attack = True
        elif origin in victim_asns:
            origin_type = "VICTIM"
            is_attack = False
        elif rpki_nodes and origin in rpki_nodes:
            origin_type = "RPKI_NODE"
            is_attack = False
        else:
            origin_type = "NON_RPKI_NODE"
            is_attack = False

        announcement_dict = {
            'prefix': ann.prefix,
            'origin_asn': origin,
            'as_path': list(ann.as_path),
            'next_hop_asn': ann.next_hop_asn,
            'timestamp': ann.timestamp,
            'timestamp_readable': datetime.fromtimestamp(ann.timestamp).strftime('%Y-%m-%d %H:%M:%S'),
            'origin_type': origin_type,
            'is_attack': is_attack,
        }

        exported.append(announcement_dict)

    # Sort by timestamp (chronological order)
    exported.sort(key=lambda x: x['timestamp'])

    return exported


def print_announcement_timeline(
    announcements: tuple[Announcement, ...],
    attacker_asns: FrozenSet[int],
    victim_asns: FrozenSet[int],
) -> None:
    """
    Print a human-readable timeline of announcements

    Args:
        announcements: Tuple of BGPy announcements with timestamps
        attacker_asns: Set of attacker ASNs
        victim_asns: Set of victim ASNs
    """
    # Sort by timestamp
    sorted_anns = sorted(announcements, key=lambda a: a.timestamp)

    if not sorted_anns:
        print("No announcements to display")
        return

    base_time = sorted_anns[0].timestamp

    print("\n" + "="*80)
    print("BGP Announcement Timeline")
    print("="*80)

    for ann in sorted_anns:
        origin = ann.origin

        # Determine type
        if origin in attacker_asns:
            role = "🔴 ATTACKER"
        elif origin in victim_asns:
            role = "✅ VICTIM  "
        else:
            role = "📡 OTHER   "

        timestamp_str = datetime.fromtimestamp(ann.timestamp).strftime('%Y-%m-%d %H:%M:%S')
        relative_time = ann.timestamp - base_time

        print(f"{role} | T+{relative_time:4d}s | {timestamp_str} | AS{origin:6d} → {ann.prefix}")

    print("="*80 + "\n")


# Example usage
if __name__ == "__main__":
    from bgpy.simulation_engine import ROV, BGP, SimulationEngine
    from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
    from bgpy.as_graphs import CAIDAASGraphConstructor
    import json
    from pathlib import Path

    print("="*80)
    print("BGPSentry: Realistic Timestamp Generation for BGP Announcements")
    print("="*80)

    # Step 1: Run normal BGPy simulation
    print("\n[1] Running BGPy simulation...")
    as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)

    config = ScenarioConfig(
        ScenarioCls=PrefixHijack,
        AdoptPolicyCls=ROV,
        BasePolicyCls=BGP,
    )

    scenario = config.ScenarioCls(
        scenario_config=config,
        percent_adoption=0.3,
        engine=engine,
    )

    print(f"   Total ASes: {len(engine.as_graph.as_dict)}")
    print(f"   RPKI nodes: {len(scenario.adopting_asns)}")
    print(f"   Victim: AS{list(scenario.victim_asns)[0]}")
    print(f"   Attacker: AS{list(scenario.attacker_asns)[0]}")
    print(f"   Original announcements: {len(scenario.announcements)}")

    # Step 2: Add realistic timestamps
    print("\n[2] Adding realistic timestamps...")

    base_timestamp = int(time.time())
    print(f"   Base timestamp: {base_timestamp}")
    print(f"   Base time: {datetime.fromtimestamp(base_timestamp).strftime('%Y-%m-%d %H:%M:%S')}")

    timestamped_announcements = add_realistic_timestamps(
        scenario.announcements,
        scenario.attacker_asns,
        scenario.victim_asns,
        base_timestamp=base_timestamp,
        victim_delay_range=(0, 300),      # Victim: 0-5 minutes
        attacker_delay_range=(600, 1200), # Attacker: 10-20 minutes after base
        other_delay_range=(0, 600),       # Others: 0-10 minutes
    )

    print(f"   ✅ Assigned timestamps to {len(timestamped_announcements)} announcements")

    # Step 3: Show timeline
    print("\n[3] Announcement Timeline:")
    print_announcement_timeline(
        timestamped_announcements,
        scenario.attacker_asns,
        scenario.victim_asns,
    )

    # Step 4: Export for BGPSentry
    print("[4] Exporting for BGPSentry...")

    bgpsentry_data = export_announcements_for_bgpsentry(
        timestamped_announcements,
        scenario.attacker_asns,
        scenario.victim_asns,
        rpki_nodes=scenario.adopting_asns,
    )

    print(f"   ✅ Exported {len(bgpsentry_data)} announcements")

    # Step 5: Save to file
    output_dir = Path("./bgpsentry_data")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "bgp_announcements_with_timestamps.json"

    with open(output_file, 'w') as f:
        json.dump(bgpsentry_data, f, indent=2)

    print(f"   ✅ Saved to: {output_file}")

    # Step 6: Show sample data
    print("\n[5] Sample BGPSentry Data (first 2 announcements):")
    print("="*80)

    for ann_data in bgpsentry_data[:2]:
        print(f"\nPrefix: {ann_data['prefix']}")
        print(f"  Origin: AS{ann_data['origin_asn']} ({ann_data['origin_type']})")
        print(f"  AS Path: {' → '.join(map(str, ann_data['as_path']))}")
        print(f"  Timestamp: {ann_data['timestamp']} ({ann_data['timestamp_readable']})")
        print(f"  Is Attack: {ann_data['is_attack']}")

    print("\n" + "="*80)
    print("✅ DONE! BGP announcements ready for BGPSentry with realistic timestamps")
    print("="*80)

    print(f"""
Next Steps:
1. Load announcements from {output_file}
2. Feed to BGPSentry blockchain stack
3. BGPSentry handles rate mismatch (sampling/summary)
4. Consensus runs (30-50s per round)
5. Write to blockchain with original BGP timestamps
6. Update AS historic behavior ratings
""")

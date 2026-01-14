#!/usr/bin/env python3
"""
BGPSentry Data Exporter

Export BGP announcements from BGPy simulations with realistic Unix timestamps
for BGPSentry blockchain processing.

This works with the MODIFIED BGPy core that includes realistic timestamps.
"""

import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, FrozenSet

from bgpy.simulation_engine import ROV, BGP, SimulationEngine, Announcement
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack, SubprefixHijack, Scenario
from bgpy.as_graphs import CAIDAASGraphConstructor
from bgpy.shared.enums import Timestamps


def export_announcements_for_bgpsentry(
    announcements: tuple[Announcement, ...],
    attacker_asns: FrozenSet[int],
    victim_asns: FrozenSet[int],
    rpki_nodes: FrozenSet[int] | None = None,
) -> List[Dict]:
    """
    Export BGP announcements in BGPSentry-compatible JSON format

    Args:
        announcements: Tuple of BGPy announcements (with realistic timestamps)
        attacker_asns: Set of attacker ASNs
        victim_asns: Set of victim ASNs
        rpki_nodes: Set of RPKI node ASNs (optional)

    Returns:
        List of announcement dicts ready for BGPSentry blockchain processing
    """
    exported = []

    for ann in announcements:
        origin = ann.origin

        # Classify origin type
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
            'timestamp': ann.timestamp,  # Unix timestamp from BGPy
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
    """Print human-readable timeline of BGP announcements"""

    sorted_anns = sorted(announcements, key=lambda a: a.timestamp)

    if not sorted_anns:
        print("No announcements to display")
        return

    base_time = sorted_anns[0].timestamp

    print("\n" + "="*80)
    print("BGP Announcement Timeline (Realistic Timestamps from Modified BGPy)")
    print("="*80)

    for ann in sorted_anns:
        origin = ann.origin

        if origin in attacker_asns:
            role = "🔴 ATTACKER"
        elif origin in victim_asns:
            role = "✅ VICTIM  "
        else:
            role = "📡 OTHER   "

        timestamp_str = datetime.fromtimestamp(ann.timestamp).strftime('%Y-%m-%d %H:%M:%S')
        relative_time = ann.timestamp - base_time

        print(f"{role} | T+{relative_time:5d}s | {timestamp_str} | AS{origin:6d} → {ann.prefix}")

    print("="*80 + "\n")


def run_simulation_and_export(
    scenario_cls=PrefixHijack,
    percent_adoption=0.3,
    output_dir="bgpsentry_data",
    base_timestamp: int | None = None
) -> str:
    """
    Run BGPy simulation with realistic timestamps and export for BGPSentry

    Args:
        scenario_cls: Scenario class to run (PrefixHijack, SubprefixHijack, etc.)
        percent_adoption: Percentage of RPKI adoption
        output_dir: Directory to save output files
        base_timestamp: Base Unix timestamp (default: current time)

    Returns:
        Path to output file
    """
    print("="*80)
    print(f"BGPSentry: Export BGP Announcements from {scenario_cls.__name__}")
    print("="*80)

    # Set base timestamp for realistic timing
    Timestamps.set_base_timestamp(base_timestamp)
    base_time = Timestamps.get_base_timestamp()

    print(f"\n[1] Simulation Configuration:")
    print(f"   Base timestamp: {base_time}")
    print(f"   Base time: {datetime.fromtimestamp(base_time).strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"   Scenario: {scenario_cls.__name__}")
    print(f"   RPKI adoption: {percent_adoption * 100}%")

    # Build topology
    print(f"\n[2] Building AS topology...")
    as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)
    print(f"   ✅ Loaded {len(engine.as_graph.as_dict)} ASes")

    # Create scenario
    print(f"\n[3] Creating scenario...")
    config = ScenarioConfig(
        ScenarioCls=scenario_cls,
        AdoptPolicyCls=ROV,
        BasePolicyCls=BGP,
    )

    scenario = config.ScenarioCls(
        scenario_config=config,
        percent_adoption=percent_adoption,
        engine=engine,
    )

    print(f"   Victim ASes: {list(scenario.victim_asns)}")
    print(f"   Attacker ASes: {list(scenario.attacker_asns)}")
    print(f"   RPKI nodes: {len(scenario.adopting_asns)}")
    print(f"   Announcements generated: {len(scenario.announcements)}")

    # Show announcement timeline
    print("\n[4] BGP Announcement Timeline:")
    print_announcement_timeline(
        scenario.announcements,
        scenario.attacker_asns,
        scenario.victim_asns,
    )

    # Export for BGPSentry
    print("[5] Exporting for BGPSentry...")
    bgpsentry_data = export_announcements_for_bgpsentry(
        scenario.announcements,
        scenario.attacker_asns,
        scenario.victim_asns,
        rpki_nodes=scenario.adopting_asns,
    )

    # Save to file
    output_path = Path(output_dir)
    output_path.mkdir(exist_ok=True)

    output_file = output_path / f"bgp_announcements_{scenario_cls.__name__.lower()}.json"

    with open(output_file, 'w') as f:
        json.dump(bgpsentry_data, f, indent=2)

    print(f"   ✅ Exported {len(bgpsentry_data)} announcements")
    print(f"   ✅ Saved to: {output_file}")

    # Save summary
    summary = {
        "simulation_metadata": {
            "scenario": scenario_cls.__name__,
            "base_timestamp": base_time,
            "base_time_readable": datetime.fromtimestamp(base_time).strftime('%Y-%m-%d %H:%M:%S'),
            "victim_asns": list(scenario.victim_asns),
            "attacker_asns": list(scenario.attacker_asns),
            "total_ases": len(engine.as_graph.as_dict),
            "rpki_adoption": percent_adoption,
            "rpki_nodes_count": len(scenario.adopting_asns),
        },
        "announcements": bgpsentry_data,
        "statistics": {
            "total_announcements": len(bgpsentry_data),
            "attack_announcements": sum(1 for a in bgpsentry_data if a['is_attack']),
            "legitimate_announcements": sum(1 for a in bgpsentry_data if not a['is_attack']),
        }
    }

    summary_file = output_path / f"summary_{scenario_cls.__name__.lower()}.json"
    with open(summary_file, 'w') as f:
        json.dump(summary, f, indent=2)

    print(f"   ✅ Saved summary to: {summary_file}")

    # Reset timestamp for next simulation
    Timestamps.reset_base_timestamp()

    print("\n" + "="*80)
    print("✅ DONE! Data ready for BGPSentry blockchain")
    print("="*80)

    print(f"""
BGPSentry Integration:
1. Load announcements from {output_file}
2. BGP announcements have realistic Unix timestamps
3. Feed to BGPSentry blockchain stack
4. Handle rate mismatch with sampling/summary
5. Run PoP consensus (30-50s per round)
6. Write to blockchain with original BGP timestamps
7. Update AS historic behavior ratings
""")

    return str(output_file)


if __name__ == "__main__":
    import sys

    print("BGPSentry Data Export Tool")
    print("Exports BGP announcements with realistic timestamps from modified BGPy core\n")

    # Example 1: Prefix Hijack
    print("\n" + "="*80)
    print("Example 1: Prefix Hijack Scenario")
    print("="*80)
    output_file1 = run_simulation_and_export(
        scenario_cls=PrefixHijack,
        percent_adoption=0.3,
    )

    print(f"\n📄 View the data: cat {output_file1}")
    print(f"📄 Or use: python3 -m json.tool {output_file1}")

    # Example 2: Subprefix Hijack
    print("\n" + "="*80)
    print("Example 2: Subprefix Hijack Scenario")
    print("="*80)
    output_file2 = run_simulation_and_export(
        scenario_cls=SubprefixHijack,
        percent_adoption=0.3,
    )

    print(f"\n📄 View the data: cat {output_file2}")

    print("\n" + "="*80)
    print("🎯 All exports complete! Data ready for BGPSentry")
    print("="*80)

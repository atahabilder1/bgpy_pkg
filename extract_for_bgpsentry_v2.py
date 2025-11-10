#!/usr/bin/env python3
"""
Extract announcements observed by RPKI nodes for BGPSentry
(Including attacker/victim announcements that RPKI nodes need to rate)

Goal:
1. RPKI nodes observe ALL announcements
2. Rate them (legitimate vs attack)
3. Store for blockchain consensus
"""

import json
from pathlib import Path

from bgpy.simulation_engine import ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor


def main():
    print("="*70)
    print("BGPSentry: RPKI Nodes Observing & Rating Announcements")
    print("="*70)

    # Step 1: Setup simulation
    print("\n[1] Building topology and scenario...")
    as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)

    config = ScenarioConfig(
        ScenarioCls=PrefixHijack,
        AdoptPolicyCls=ROV,  # RPKI nodes (observers)
        BasePolicyCls=BGP,   # Non-RPKI nodes
    )

    scenario = config.ScenarioCls(
        scenario_config=config,
        percent_adoption=0.3,  # 30% are RPKI-enabled
        engine=engine,
    )

    print(f"   Total ASes: {len(engine.as_graph.as_dict)}")
    print(f"   RPKI nodes (observers): {len(scenario.adopting_asns)}")
    print(f"   Non-RPKI nodes: {len(engine.as_graph.as_dict) - len(scenario.adopting_asns)}")
    print(f"   Attacker: AS{list(scenario.attacker_asns)[0]}")
    print(f"   Victim: AS{list(scenario.victim_asns)[0]}")

    # Step 2: Run simulation
    print("\n[2] Running BGP propagation...")
    scenario.setup_engine(engine)
    engine.run(scenario=scenario)
    print("   ✅ Simulation complete!")

    # Step 3: Extract ALL announcements observed by RPKI nodes
    print("\n[3] Extracting observations from RPKI nodes...")

    rpki_nodes = scenario.adopting_asns
    observations = {}
    total_observations = 0

    # Sample first 10 RPKI nodes (for performance)
    sample_rpki_nodes = list(rpki_nodes)[:10]

    for rpki_asn in sample_rpki_nodes:
        as_obj = engine.as_graph.as_dict[rpki_asn]

        if not hasattr(as_obj.policy, 'local_rib'):
            continue

        local_rib = as_obj.policy.local_rib
        if not local_rib:
            continue

        announcements_observed = []

        for prefix, announcement in local_rib.items():
            if announcement is None:
                continue

            # Get announcement details
            origin_asn = announcement.origin
            is_rpki_origin = origin_asn in rpki_nodes
            is_attack = origin_asn in scenario.attacker_asns
            is_victim = origin_asn in scenario.victim_asns

            # Categorize the origin
            if is_attack:
                origin_type = "ATTACKER"
            elif is_victim:
                origin_type = "VICTIM"
            elif is_rpki_origin:
                origin_type = "RPKI_NODE"
            else:
                origin_type = "NON_RPKI_NODE"

            announcements_observed.append({
                'prefix': announcement.prefix,
                'as_path': list(announcement.as_path),
                'origin_asn': origin_asn,
                'origin_type': origin_type,
                'next_hop_asn': announcement.next_hop_asn,
                'timestamp': announcement.timestamp,
                'is_attack': is_attack,
            })
            total_observations += 1

        if announcements_observed:
            observations[rpki_asn] = announcements_observed

    print(f"   ✅ Sampled {len(observations)} RPKI nodes")
    print(f"   ✅ Total announcements observed: {total_observations}")

    # Step 4: Analyze observations
    print("\n[4] Analysis:")

    attack_count = 0
    legitimate_count = 0

    for rpki_asn, anns in observations.items():
        for ann in anns:
            if ann['is_attack']:
                attack_count += 1
            else:
                legitimate_count += 1

    print(f"   Legitimate announcements: {legitimate_count}")
    print(f"   Attack announcements: {attack_count}")

    # Step 5: Display detailed observations
    print("\n[5] Detailed observations (first 3 RPKI nodes):")
    print("="*70)

    for i, (rpki_asn, announcements) in enumerate(list(observations.items())[:3]):
        print(f"\n🔍 RPKI Observer: AS{rpki_asn}")
        print(f"   Role: RPKI-enabled node (can validate ROAs)")
        print(f"   Observing {len(announcements)} announcement(s):\n")

        for ann in announcements:
            attack_label = "🔴 ATTACK" if ann['is_attack'] else "✅ LEGITIMATE"
            print(f"   ┌─ Announcement:")
            print(f"   │  Prefix: {ann['prefix']}")
            print(f"   │  Origin: AS{ann['origin_asn']} ({ann['origin_type']})")
            print(f"   │  AS Path: {' → '.join(map(str, ann['as_path']))}")
            print(f"   │  Classification: {attack_label}")
            print(f"   └─ Next Hop: AS{ann['next_hop_asn']}\n")

    # Step 6: Show what RPKI nodes should do (for BGPSentry)
    print("="*70)
    print("BGPSentry Processing Logic:")
    print("="*70)

    sample_rpki = list(observations.keys())[0]
    sample_anns = observations[sample_rpki]

    print(f"\nExample: AS{sample_rpki} (RPKI node) processes announcements:\n")

    for ann in sample_anns[:2]:  # Show first 2
        print(f"Announcement: {ann['prefix']} from AS{ann['origin_asn']}")
        print(f"  1. Network Stack: Receive & process")
        print(f"  2. Blockchain Stack: Validate against ROA")

        if ann['is_attack']:
            print(f"     → ROA Check: INVALID ❌")
            print(f"     → Trust Score: 0.1 (very low)")
            print(f"     → Proposal: 'AS{ann['origin_asn']} announcement is INVALID'")
        else:
            print(f"     → ROA Check: VALID ✅")
            print(f"     → Trust Score: 0.9 (high)")
            print(f"     → Proposal: 'AS{ann['origin_asn']} announcement is VALID'")

        print(f"  3. Broadcast proposal to other RPKI nodes")
        print(f"  4. Vote on other nodes' proposals")
        print(f"  5. Consensus & blockchain write\n")

    # Step 7: Save data
    print("="*70)
    print("[6] Saving data for blockchain processing...")

    output_dir = Path("./bgpsentry_data")
    output_dir.mkdir(exist_ok=True)

    # Save observations
    output_file = output_dir / "rpki_observations.json"
    with open(output_file, 'w') as f:
        obs_serializable = {str(k): v for k, v in observations.items()}
        json.dump(obs_serializable, f, indent=2)

    print(f"   ✅ Saved observations to: {output_file}")

    # Save summary
    summary = {
        "simulation_info": {
            "scenario": scenario.__class__.__name__,
            "attacker_asn": list(scenario.attacker_asns)[0],
            "victim_asn": list(scenario.victim_asns)[0],
            "total_ases": len(engine.as_graph.as_dict),
            "rpki_observers": len(rpki_nodes),
            "rpki_sampled": len(observations),
        },
        "observations": {
            "total_announcements": total_observations,
            "legitimate": legitimate_count,
            "attacks": attack_count,
        }
    }

    summary_file = output_dir / "summary.json"
    with open(summary_file, 'w') as f:
        json.dump(summary, f, indent=2)

    print(f"   ✅ Saved summary to: {summary_file}")

    # Step 8: Instructions
    print("\n" + "="*70)
    print("BGPSENTRY WORKFLOW:")
    print("="*70)
    print("""
For each RPKI node (observer):
  1. Load announcements from rpki_observations.json
  2. Network Stack: Process each announcement
  3. Blockchain Stack:
     - Validate against ROA
     - Create proposal (VALID/INVALID + trust score)
     - Broadcast to other RPKI nodes
  4. Consensus Engine:
     - Receive proposals from other RPKI nodes
     - Vote on each proposal
     - Achieve consensus (Proof of Population)
  5. Blockchain:
     - Write consensus result
     - Build long-term reputation for each origin AS

This enables:
✓ Rating non-RPKI nodes
✓ Detecting attacks via consensus
✓ Building trust scores over time
""")

    print("="*70)
    print("✅ DONE! Data ready for BGPSentry blockchain processing")
    print("="*70)


if __name__ == "__main__":
    main()

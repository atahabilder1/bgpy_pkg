#!/usr/bin/env python3
"""
Extract Non-RPKI announcements observed by RPKI nodes for BGPSentry

Goal:
1. Run BGPy simulation
2. Get all RPKI nodes (observers)
3. Filter: Only look at announcements from Non-RPKI nodes
4. Store these for blockchain processing
"""

import json
from pathlib import Path

from bgpy.simulation_engine import ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor


def main():
    print("="*70)
    print("BGPSentry: Extract Non-RPKI Announcements for RPKI Observers")
    print("="*70)

    # Step 1: Setup simulation
    print("\n[1] Building topology and scenario...")
    as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)

    config = ScenarioConfig(
        ScenarioCls=PrefixHijack,
        AdoptPolicyCls=ROV,  # RPKI nodes
        BasePolicyCls=BGP,   # Non-RPKI nodes
    )

    scenario = config.ScenarioCls(
        scenario_config=config,
        percent_adoption=0.3,  # 30% are RPKI-enabled
        engine=engine,
    )

    print(f"   Total ASes: {len(engine.as_graph.as_dict)}")
    print(f"   RPKI nodes: {len(scenario.adopting_asns)}")
    print(f"   Non-RPKI nodes: {len(engine.as_graph.as_dict) - len(scenario.adopting_asns)}")
    print(f"   Attacker: AS{list(scenario.attacker_asns)[0]}")
    print(f"   Victim: AS{list(scenario.victim_asns)[0]}")

    # Step 2: Run simulation
    print("\n[2] Running BGP propagation...")
    scenario.setup_engine(engine)
    engine.run(scenario=scenario)
    print("   ✅ Simulation complete!")

    # Step 3: Identify RPKI and Non-RPKI nodes
    print("\n[3] Categorizing nodes...")
    rpki_nodes = scenario.adopting_asns
    non_rpki_nodes = set(engine.as_graph.as_dict.keys()) - rpki_nodes

    # Remove attacker and victim from non-rpki (they're special)
    non_rpki_nodes = non_rpki_nodes - scenario.attacker_asns - scenario.victim_asns

    print(f"   RPKI observers: {len(rpki_nodes)}")
    print(f"   Non-RPKI nodes (to monitor): {len(non_rpki_nodes)}")

    # Step 4: Extract Non-RPKI announcements observed by RPKI nodes
    print("\n[4] Extracting observations...")

    observations = {}  # RPKI ASN -> list of non-RPKI announcements
    total_observations = 0

    for rpki_asn in rpki_nodes:
        as_obj = engine.as_graph.as_dict[rpki_asn]

        # Get the local RIB (what this RPKI node sees)
        if not hasattr(as_obj.policy, 'local_rib'):
            continue

        local_rib = as_obj.policy.local_rib
        if not local_rib:
            continue

        non_rpki_announcements = []

        for prefix, announcement in local_rib.items():
            if announcement is None:
                continue

            # FILTER: Only announcements from Non-RPKI nodes
            origin_asn = announcement.origin

            if origin_asn in non_rpki_nodes:
                # This announcement is from a Non-RPKI node!
                non_rpki_announcements.append({
                    'prefix': announcement.prefix,
                    'as_path': list(announcement.as_path),
                    'origin_asn': announcement.origin,
                    'next_hop_asn': announcement.next_hop_asn,
                    'timestamp': announcement.timestamp,
                    'is_attack': announcement.origin in scenario.attacker_asns,
                })
                total_observations += 1

        if non_rpki_announcements:
            observations[rpki_asn] = non_rpki_announcements

    print(f"   ✅ Found {len(observations)} RPKI nodes with Non-RPKI observations")
    print(f"   ✅ Total Non-RPKI announcements observed: {total_observations}")

    # Step 5: Display sample observations
    print("\n[5] Sample observations (first 3 RPKI nodes):")
    print("="*70)

    for i, (rpki_asn, announcements) in enumerate(list(observations.items())[:3]):
        print(f"\nRPKI Observer: AS{rpki_asn}")
        print(f"  Observing {len(announcements)} Non-RPKI announcement(s):")

        for ann in announcements:
            attack_label = "🔴 ATTACK" if ann['is_attack'] else "✅ LEGIT"
            print(f"\n    Prefix: {ann['prefix']}")
            print(f"    Origin: AS{ann['origin_asn']} (Non-RPKI node)")
            print(f"    AS Path: {ann['as_path']}")
            print(f"    Type: {attack_label}")

    # Step 6: Save to file for blockchain processing
    print("\n[6] Saving data for blockchain processing...")

    output_dir = Path("./bgpsentry_data")
    output_dir.mkdir(exist_ok=True)

    # Save observations
    output_file = output_dir / "rpki_observations_of_non_rpki.json"
    with open(output_file, 'w') as f:
        # Convert set keys to strings for JSON
        obs_serializable = {str(k): v for k, v in observations.items()}
        json.dump(obs_serializable, f, indent=2)

    print(f"   ✅ Saved to: {output_file}")

    # Save summary
    summary = {
        "simulation_info": {
            "scenario": scenario.__class__.__name__,
            "attacker_asn": list(scenario.attacker_asns)[0],
            "victim_asn": list(scenario.victim_asns)[0],
            "total_ases": len(engine.as_graph.as_dict),
            "rpki_nodes": len(rpki_nodes),
            "non_rpki_nodes": len(non_rpki_nodes),
        },
        "observations": {
            "rpki_observers_with_data": len(observations),
            "total_non_rpki_announcements": total_observations,
        },
        "blockchain_ready": True
    }

    summary_file = output_dir / "summary.json"
    with open(summary_file, 'w') as f:
        json.dump(summary, f, indent=2)

    print(f"   ✅ Saved summary to: {summary_file}")

    # Step 7: Instructions for blockchain processing
    print("\n" + "="*70)
    print("NEXT STEPS FOR BGPSENTRY:")
    print("="*70)
    print("""
1. Load observations from: bgpsentry_data/rpki_observations_of_non_rpki.json

2. For each RPKI node:
   - Read announcements from Non-RPKI nodes
   - Network Stack: Process announcement
   - Blockchain Stack: Validate against ROA
   - Create proposal

3. Consensus:
   - All RPKI nodes vote on each Non-RPKI announcement
   - Achieve consensus (Proof of Population)

4. Blockchain:
   - Write consensus result
   - Rate the Non-RPKI node's behavior

This gives you long-term trust ratings for Non-RPKI nodes!
""")

    print("="*70)
    print("✅ DONE!")
    print("="*70)


if __name__ == "__main__":
    main()

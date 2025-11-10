#!/usr/bin/env python3
"""
Detailed example: All the places you can get BGP announcements from BGPy

There are 3 main places to get announcements:
1. Initial announcements (seeded by scenario)
2. Announcements received by each AS (in their RIBs)
3. Announcements sent between ASes (during propagation)
"""

from bgpy.simulation_engine import Announcement, ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor


def print_announcement(ann, scenario):
    """Helper function to print announcement details"""
    is_attack = ann.origin in scenario.attacker_asns
    print(f"    Prefix: {ann.prefix}")
    print(f"    AS Path: {ann.as_path}")
    print(f"    Origin: {ann.origin}")
    print(f"    Next Hop: {ann.next_hop_asn}")
    print(f"    Timestamp: {ann.timestamp}")
    print(f"    Type: {'🔴 ATTACK' if is_attack else '✅ LEGITIMATE'}")


def main():
    # Setup
    print("Building topology and scenario...")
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

    print(f"\nScenario: {scenario.__class__.__name__}")
    print(f"Attacker: AS{list(scenario.attacker_asns)[0]}")
    print(f"Victim: AS{list(scenario.victim_asns)[0]}")
    print(f"RPKI nodes: {len(scenario.adopting_asns)}")

    # ========================================================================
    # METHOD 1: Get initial announcements (before propagation)
    # ========================================================================
    print("\n" + "="*70)
    print("METHOD 1: INITIAL ANNOUNCEMENTS (from scenario)")
    print("="*70)
    print("\nThese are the announcements that start the simulation")
    print("(seeded by attacker and victim)\n")

    for i, ann in enumerate(scenario.announcements, 1):
        print(f"Announcement {i}:")
        print_announcement(ann, scenario)
        print()

    # Run simulation
    print("="*70)
    print("Running BGP propagation simulation...")
    print("="*70)
    scenario.setup_engine(engine)
    engine.run(scenario=scenario)
    print("✅ Simulation complete!\n")

    # ========================================================================
    # METHOD 2: Get announcements from each AS's Local RIB
    # ========================================================================
    print("="*70)
    print("METHOD 2: ANNOUNCEMENTS IN EACH AS's LOCAL RIB")
    print("="*70)
    print("\nLocal RIB = Final routing table after BGP convergence")
    print("This shows what each AS CHOSE as best route\n")

    # Sample a few ASes
    sample_rpki = list(scenario.adopting_asns)[:2]
    sample_non_rpki = [asn for asn in engine.as_graph.as_dict.keys()
                       if asn not in scenario.adopting_asns
                       and asn not in scenario.attacker_asns
                       and asn not in scenario.victim_asns][:2]

    print("\n--- RPKI-ENABLED ASes ---")
    for asn in sample_rpki:
        as_obj = engine.as_graph.as_dict[asn]
        print(f"\nAS {asn} (RPKI):")

        if hasattr(as_obj.policy, 'local_rib') and as_obj.policy.local_rib:
            for prefix, ann in as_obj.policy.local_rib.items():
                if ann:
                    print(f"  Selected route for {prefix}:")
                    print_announcement(ann, scenario)
        else:
            print("  No routes in RIB")

    print("\n--- NON-RPKI ASes ---")
    for asn in sample_non_rpki:
        as_obj = engine.as_graph.as_dict[asn]
        print(f"\nAS {asn} (Non-RPKI):")

        if hasattr(as_obj.policy, 'local_rib') and as_obj.policy.local_rib:
            for prefix, ann in as_obj.policy.local_rib.items():
                if ann:
                    print(f"  Selected route for {prefix}:")
                    print_announcement(ann, scenario)
        else:
            print("  No routes in RIB")

    # ========================================================================
    # METHOD 3: Get announcements from RIBs-In (all received)
    # ========================================================================
    print("\n" + "="*70)
    print("METHOD 3: ALL ANNOUNCEMENTS RECEIVED (RIBs-In)")
    print("="*70)
    print("\nRIBs-In = ALL announcements received from neighbors")
    print("(not just the best one)\n")

    # Pick one AS to examine in detail
    sample_asn = list(sample_rpki)[0]
    as_obj = engine.as_graph.as_dict[sample_asn]

    print(f"AS {sample_asn} detailed view:")

    if hasattr(as_obj.policy, 'ribs_in'):
        ribs_in = as_obj.policy.ribs_in

        if ribs_in:
            for prefix, rib_dict in ribs_in.items():
                print(f"\n  Prefix: {prefix}")
                print(f"  Received announcements from {len(rib_dict)} neighbors:")

                for neighbor_asn, ann in rib_dict.items():
                    if ann:
                        print(f"\n    From AS{neighbor_asn}:")
                        print(f"      AS Path: {ann.as_path}")
                        print(f"      Origin: {ann.origin}")
                        is_attack = ann.origin in scenario.attacker_asns
                        print(f"      Type: {'🔴 ATTACK' if is_attack else '✅ LEGITIMATE'}")
        else:
            print("  No RIBs-In data")
    else:
        print("  RIBs-In not available")

    # ========================================================================
    # SUMMARY: What each method gives you
    # ========================================================================
    print("\n" + "="*70)
    print("SUMMARY: When to use each method")
    print("="*70)
    print("""
METHOD 1: scenario.announcements
  • Initial announcements (attacker + victim)
  • Before propagation
  • Use for: Ground truth, knowing what was injected

METHOD 2: as_obj.policy.local_rib
  • Final routing decision for each AS
  • After propagation (one route per prefix)
  • Use for: What route each AS chose (for BGPSentry feeds)

METHOD 3: as_obj.policy.ribs_in
  • All announcements received from all neighbors
  • Multiple routes per prefix
  • Use for: Detailed analysis, seeing all options AS had
""")

    print("="*70)
    print("For BGPSentry: Use METHOD 2 (local_rib)")
    print("This shows what each AS actually selected and would announce")
    print("="*70)


if __name__ == "__main__":
    main()

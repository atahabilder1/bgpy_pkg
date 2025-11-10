#!/usr/bin/env python3
"""
Simple example: Extract BGP announcements from BGPy simulation
"""

from bgpy.simulation_engine import Announcement, ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor

# Step 1: Build the AS topology
print("Step 1: Building AS topology...")
as_graph = CAIDAASGraphConstructor().run()
print(f"  Loaded {len(as_graph.as_dict)} ASes")

# Step 2: Create simulation engine
print("\nStep 2: Creating simulation engine...")
engine = SimulationEngine(as_graph)

# Step 3: Configure scenario
print("\nStep 3: Configuring scenario (Prefix Hijack)...")
config = ScenarioConfig(
    ScenarioCls=PrefixHijack,
    AdoptPolicyCls=ROV,  # RPKI-enabled nodes
    BasePolicyCls=BGP,   # Regular BGP nodes
)

# Step 4: Create scenario instance
print("\nStep 4: Creating scenario...")
scenario = config.ScenarioCls(
    scenario_config=config,
    percent_adoption=0.3,  # 30% use RPKI
    engine=engine,
)

print(f"  Attacker ASNs: {scenario.attacker_asns}")
print(f"  Victim ASNs: {scenario.victim_asns}")
print(f"  RPKI-enabled ASNs: {len(scenario.adopting_asns)} ASes")

# Step 5: Get initial announcements (before propagation)
print("\n" + "="*70)
print("INITIAL ANNOUNCEMENTS (seeded by scenario)")
print("="*70)

for i, ann in enumerate(scenario.announcements, 1):
    print(f"\nAnnouncement {i}:")
    print(f"  Prefix: {ann.prefix}")
    print(f"  AS Path: {ann.as_path}")
    print(f"  Origin ASN: {ann.origin}")
    print(f"  Next Hop: {ann.next_hop_asn}")
    print(f"  Timestamp: {ann.timestamp}")
    print(f"  Is Attack: {ann.origin in scenario.attacker_asns}")

# Step 6: Setup and run simulation
print("\n" + "="*70)
print("RUNNING BGP PROPAGATION...")
print("="*70)
scenario.setup_engine(engine)
engine.run(scenario=scenario)
print("Propagation complete!")

# Step 7: Extract what each AS received (after propagation)
print("\n" + "="*70)
print("ANNOUNCEMENTS RECEIVED BY EACH AS (after propagation)")
print("="*70)

# Pick a few sample ASes to examine
sample_asns = list(scenario.adopting_asns)[:3]  # First 3 RPKI nodes

for asn in sample_asns:
    as_obj = engine.as_graph.as_dict[asn]

    print(f"\n{'='*70}")
    print(f"AS {asn} (RPKI-enabled)")
    print(f"{'='*70}")

    # Check local RIB (final routing table)
    if hasattr(as_obj.policy, 'local_rib'):
        local_rib = as_obj.policy.local_rib

        if local_rib:
            for prefix, announcement in local_rib.items():
                if announcement:  # Some might be None
                    print(f"\n  Prefix: {prefix}")
                    print(f"    AS Path: {announcement.as_path}")
                    print(f"    Origin: {announcement.origin}")
                    print(f"    Next Hop: {announcement.next_hop_asn}")
                    print(f"    Timestamp: {announcement.timestamp}")
                    print(f"    Is Attack: {announcement.origin in scenario.attacker_asns}")
        else:
            print("  (No announcements in RIB)")
    else:
        print("  (No RIB available)")

print("\n" + "="*70)
print("DONE!")
print("="*70)

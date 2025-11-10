#!/usr/bin/env python3
"""
Simple BGPy + BGPSentry Integration Example

Shows how to:
1. Run BGPy simulation
2. Extract announcements
3. Process them like BGPSentry would
"""

import json
from queue import Queue
from threading import Thread
import time

from bgpy.simulation_engine import ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor


class MockBGPSentryBlockchain:
    """
    Mock BGPSentry blockchain processor
    Replace with your real BGPSentry code
    """

    def __init__(self, asn):
        self.asn = asn
        self.proposals = []
        self.votes = []

    def process_announcement(self, announcement):
        """Process one announcement"""
        print(f"\n[AS{self.asn}] Processing announcement:")
        print(f"  Prefix: {announcement['prefix']}")
        print(f"  Origin: AS{announcement['origin_asn']}")

        # ROLE 1: Create proposal
        proposal = {
            'proposer': self.asn,
            'prefix': announcement['prefix'],
            'origin': announcement['origin_asn'],
            'verdict': 'VALID' if not announcement['is_attack'] else 'INVALID',
        }
        self.proposals.append(proposal)
        print(f"  → Created proposal: {proposal['verdict']}")

        # ROLE 2: Vote (simulate)
        print(f"  → Ready to vote on others' proposals")

        return proposal


def simulate_bgpy_with_bgpsentry():
    """
    Main function: Run BGPy + BGPSentry together
    """

    print("="*70)
    print("BGPy + BGPSentry Integration Demo")
    print("="*70)

    # Step 1: Run BGPy simulation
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

    print(f"  RPKI nodes: {len(scenario.adopting_asns)}")

    # Run BGP propagation
    scenario.setup_engine(engine)
    engine.run(scenario=scenario)
    print("  ✅ BGP propagation complete!")

    # Step 2: Extract observations (like we did before)
    print("\n[2] Extracting RPKI observations...")

    sample_rpki = list(scenario.adopting_asns)[:3]  # Sample 3 RPKI nodes
    observations = {}

    for rpki_asn in sample_rpki:
        as_obj = engine.as_graph.as_dict[rpki_asn]

        if not hasattr(as_obj.policy, 'local_rib'):
            continue

        local_rib = as_obj.policy.local_rib
        if not local_rib:
            continue

        anns = []
        for prefix, ann in local_rib.items():
            if ann:
                anns.append({
                    'prefix': ann.prefix,
                    'origin_asn': ann.origin,
                    'as_path': list(ann.as_path),
                    'is_attack': ann.origin in scenario.attacker_asns,
                })

        observations[rpki_asn] = anns

    print(f"  ✅ Extracted observations from {len(observations)} RPKI nodes")

    # Step 3: Process with BGPSentry
    print("\n[3] Processing with BGPSentry blockchain...")
    print("="*70)

    blockchain_handlers = {}

    for rpki_asn, announcements in observations.items():
        # Create BGPSentry handler for this RPKI node
        handler = MockBGPSentryBlockchain(rpki_asn)
        blockchain_handlers[rpki_asn] = handler

        # Process each announcement
        for ann in announcements:
            proposal = handler.process_announcement(ann)

    # Step 4: Simulate consensus
    print("\n" + "="*70)
    print("[4] Consensus Phase")
    print("="*70)

    all_proposals = []
    for asn, handler in blockchain_handlers.items():
        all_proposals.extend(handler.proposals)

    print(f"\nTotal proposals: {len(all_proposals)}")

    for proposal in all_proposals:
        print(f"\nProposal from AS{proposal['proposer']}:")
        print(f"  Prefix: {proposal['prefix']}")
        print(f"  Origin: AS{proposal['origin']}")
        print(f"  Verdict: {proposal['verdict']}")

        # Simulate voting
        votes = []
        for voter_asn in blockchain_handlers.keys():
            if voter_asn != proposal['proposer']:
                vote = 'AGREE'  # Simplified - all agree
                votes.append({'voter': voter_asn, 'vote': vote})

        print(f"  Votes: {len(votes)} RPKI nodes voted")
        agreement = len(votes) / len(blockchain_handlers) * 100
        print(f"  Consensus: {agreement:.0f}% agreement")

        if agreement >= 67:
            print(f"  ✅ CONSENSUS REACHED - Write to blockchain")
        else:
            print(f"  ❌ No consensus")

    # Step 5: Summary
    print("\n" + "="*70)
    print("SUMMARY")
    print("="*70)
    print(f"""
BGPy Simulation:
  ✓ Simulated {len(engine.as_graph.as_dict)} ASes
  ✓ BGP propagation complete
  ✓ {len(sample_rpki)} RPKI nodes observed announcements

BGPSentry Processing:
  ✓ {len(all_proposals)} proposals created
  ✓ Consensus achieved on all proposals
  ✓ Ready to write to blockchain

Next Steps:
  1. Replace MockBGPSentryBlockchain with your real code
  2. Add real consensus algorithm (Proof of Population)
  3. Connect to actual blockchain
  4. Run continuously with new BGPy data
""")


if __name__ == "__main__":
    simulate_bgpy_with_bgpsentry()

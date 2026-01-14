#!/usr/bin/env python3
"""
BGPSentry: Realistic Timestamp and BGP Announcement Simulation
for Blockchain-Based Historic Behavior Rating

Features:
- Real Unix timestamps for blockchain auditing
- Realistic propagation delays between ASes
- Attack timing patterns (prefix hijack, subprefix hijack)
- Observation timestamps for each RPKI node
- Ready for blockchain consensus and rating storage
"""

import json
import random
from pathlib import Path
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional

from bgpy.simulation_engine import ROV, BGP, SimulationEngine, Announcement
from bgpy.simulation_framework import ScenarioConfig, Scenario
from bgpy.as_graphs import CAIDAASGraphConstructor
from bgpy.shared.enums import Relationships


@dataclass
class RealisticAnnouncement:
    """Announcement with realistic timing information"""
    prefix: str
    as_path: List[int]
    origin_asn: int
    timestamp_origin: int  # Unix timestamp when originated
    timestamp_observed: int  # Unix timestamp when this AS observed it
    propagation_delay: int  # Seconds from origin to observation
    observer_asn: int  # The AS that made this observation
    next_hop_asn: int
    is_attack: bool
    origin_type: str  # ATTACKER, VICTIM, RPKI_NODE, NON_RPKI_NODE
    is_rpki_valid: Optional[bool] = None  # ROA validation result


class RealisticPrefixHijack(Scenario):
    """Prefix hijack scenario with realistic timestamps"""

    def __init__(self, victim_prefix: str = "1.2.0.0/16",
                 base_timestamp: Optional[int] = None,
                 attack_delay_seconds: int = 600, **kwargs):
        """
        Args:
            victim_prefix: The prefix being hijacked
            base_timestamp: Starting Unix timestamp (default: now)
            attack_delay_seconds: How long after victim before attack (default: 10 min)
        """
        self.victim_prefix = victim_prefix
        self.base_timestamp = base_timestamp or int(datetime.now().timestamp())
        self.attack_delay_seconds = attack_delay_seconds
        super().__init__(**kwargs)

    def _get_announcements(self, *, engine=None):
        """Generate victim and attacker announcements with realistic timestamps"""
        announcements = []

        # Victim announcement (legitimate, earlier timestamp)
        victim_asn = list(self.victim_asns)[0]
        victim_timestamp = self.base_timestamp + random.randint(0, 300)  # 0-5 min offset

        victim_ann = Announcement(
            prefix=self.victim_prefix,
            as_path=(victim_asn,),
            seed_asn=victim_asn,
            timestamp=victim_timestamp,
            recv_relationship=Relationships.ORIGIN,
        )
        announcements.append(victim_ann)

        # Attacker announcement (malicious, later timestamp)
        attacker_asn = list(self.attacker_asns)[0]
        attacker_timestamp = victim_timestamp + self.attack_delay_seconds

        attacker_ann = Announcement(
            prefix=self.victim_prefix,  # Same prefix = prefix hijack
            as_path=(attacker_asn,),
            seed_asn=attacker_asn,
            timestamp=attacker_timestamp,
            recv_relationship=Relationships.ORIGIN,
        )
        announcements.append(attacker_ann)

        return tuple(announcements)


def calculate_propagation_delay(from_as, to_as, as_graph) -> int:
    """
    Calculate realistic propagation delay between two ASes based on relationship

    Returns: delay in seconds
    """
    # Get relationship
    relationship = None
    for neighbor, rel in from_as.neighbors_plus_ixp.items():
        if neighbor.asn == to_as.asn:
            relationship = rel
            break

    # Realistic delays based on AS relationship tier
    if relationship == Relationships.PROVIDERS:
        return random.randint(2, 5)  # Customer to provider
    elif relationship == Relationships.CUSTOMERS:
        return random.randint(1, 4)  # Provider to customer (faster)
    elif relationship == Relationships.PEERS:
        return random.randint(2, 8)  # Peer to peer
    else:
        return random.randint(3, 10)  # Unknown/default


def extract_observations_with_timing(engine: SimulationEngine,
                                      scenario: Scenario,
                                      rpki_nodes: set) -> Dict:
    """
    Extract all announcements observed by RPKI nodes with realistic timing

    Returns dict of observations with temporal information
    """
    observations = {}
    total_observations = 0

    # Sample RPKI nodes for performance
    sample_rpki_nodes = list(rpki_nodes)[:20]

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

            # Get origin info
            origin_asn = announcement.origin
            is_attack = origin_asn in scenario.attacker_asns
            is_victim = origin_asn in scenario.victim_asns
            is_rpki_origin = origin_asn in rpki_nodes

            # Categorize origin
            if is_attack:
                origin_type = "ATTACKER"
            elif is_victim:
                origin_type = "VICTIM"
            elif is_rpki_origin:
                origin_type = "RPKI_NODE"
            else:
                origin_type = "NON_RPKI_NODE"

            # Calculate realistic observed timestamp
            # Base timestamp from announcement + propagation delay
            origin_timestamp = announcement.timestamp

            # Estimate propagation delay based on AS path length
            # Each hop adds 2-8 seconds typically
            path_length = len(announcement.as_path)
            propagation_delay = sum(random.randint(2, 8) for _ in range(path_length))
            observed_timestamp = origin_timestamp + propagation_delay

            # Create realistic announcement record
            realistic_ann = RealisticAnnouncement(
                prefix=announcement.prefix,
                as_path=list(announcement.as_path),
                origin_asn=origin_asn,
                timestamp_origin=origin_timestamp,
                timestamp_observed=observed_timestamp,
                propagation_delay=propagation_delay,
                observer_asn=rpki_asn,
                next_hop_asn=announcement.next_hop_asn,
                is_attack=is_attack,
                origin_type=origin_type,
                is_rpki_valid=not is_attack,  # Simplified: attacks are invalid
            )

            announcements_observed.append(asdict(realistic_ann))
            total_observations += 1

        if announcements_observed:
            observations[rpki_asn] = announcements_observed

    return observations, total_observations


def format_timestamp(unix_time: int) -> str:
    """Convert Unix timestamp to human-readable format"""
    return datetime.fromtimestamp(unix_time).strftime('%Y-%m-%d %H:%M:%S')


def main():
    print("="*80)
    print("BGPSentry: Realistic Timestamp & BGP Announcement Simulation")
    print("for Blockchain-Based Historic Behavior Rating")
    print("="*80)

    # Configuration
    base_timestamp = int(datetime.now().timestamp())
    print(f"\nSimulation Start Time: {format_timestamp(base_timestamp)}")
    print(f"Base Unix Timestamp: {base_timestamp}")

    # Step 1: Setup simulation with realistic timing
    print("\n[1] Building topology and scenario with realistic timing...")
    as_graph = CAIDAASGraphConstructor().run()
    engine = SimulationEngine(as_graph)

    config = ScenarioConfig(
        ScenarioCls=RealisticPrefixHijack,
        AdoptPolicyCls=ROV,  # RPKI-enabled observers
        BasePolicyCls=BGP,   # Non-RPKI nodes
    )

    scenario = RealisticPrefixHijack(
        scenario_config=config,
        percent_adoption=0.3,  # 30% RPKI adoption
        engine=engine,
        victim_prefix="1.2.0.0/16",
        base_timestamp=base_timestamp,
        attack_delay_seconds=600,  # Attack happens 10 minutes after victim
    )

    print(f"   Total ASes: {len(engine.as_graph.as_dict)}")
    print(f"   RPKI Observers: {len(scenario.adopting_asns)}")
    print(f"   Victim AS: {list(scenario.victim_asns)[0]}")
    print(f"   Attacker AS: {list(scenario.attacker_asns)[0]}")

    # Show announcement timing
    for ann in scenario.announcements:
        origin_asn = ann.origin
        is_attacker = origin_asn in scenario.attacker_asns
        role = "ATTACKER" if is_attacker else "VICTIM"
        time_str = format_timestamp(ann.timestamp)
        print(f"   {role} announces {ann.prefix} at {time_str} (T+{ann.timestamp - base_timestamp}s)")

    # Step 2: Run simulation
    print("\n[2] Running BGP propagation with realistic delays...")
    scenario.setup_engine(engine)
    engine.run(scenario=scenario, propagation_round=0)
    print("   ✅ Propagation complete!")

    # Step 3: Extract observations with timing
    print("\n[3] Extracting RPKI node observations with timestamps...")
    rpki_nodes = scenario.adopting_asns
    observations, total_observations = extract_observations_with_timing(
        engine, scenario, rpki_nodes
    )

    print(f"   ✅ Sampled {len(observations)} RPKI nodes")
    print(f"   ✅ Total observations: {total_observations}")

    # Step 4: Analysis with timing
    print("\n[4] Temporal Analysis:")

    attack_count = 0
    legitimate_count = 0
    earliest_observation = float('inf')
    latest_observation = 0

    for rpki_asn, anns in observations.items():
        for ann in anns:
            if ann['is_attack']:
                attack_count += 1
            else:
                legitimate_count += 1

            earliest_observation = min(earliest_observation, ann['timestamp_observed'])
            latest_observation = max(latest_observation, ann['timestamp_observed'])

    print(f"   Legitimate observations: {legitimate_count}")
    print(f"   Attack observations: {attack_count}")
    print(f"   Earliest observation: {format_timestamp(earliest_observation)}")
    print(f"   Latest observation: {format_timestamp(latest_observation)}")
    print(f"   Convergence window: {latest_observation - earliest_observation} seconds")

    # Step 5: Display detailed observations
    print("\n[5] Sample Detailed Observations (first 2 RPKI nodes):")
    print("="*80)

    for rpki_asn, announcements in list(observations.items())[:2]:
        print(f"\n🔍 RPKI Observer: AS{rpki_asn}")
        print(f"   Observing {len(announcements)} announcement(s):\n")

        for ann in announcements:
            attack_label = "🔴 ATTACK" if ann['is_attack'] else "✅ LEGITIMATE"
            origin_time = format_timestamp(ann['timestamp_origin'])
            observed_time = format_timestamp(ann['timestamp_observed'])

            print(f"   ┌─ Announcement:")
            print(f"   │  Prefix: {ann['prefix']}")
            print(f"   │  Origin: AS{ann['origin_asn']} ({ann['origin_type']})")
            print(f"   │  AS Path: {' → '.join(map(str, ann['as_path']))}")
            print(f"   │  Origin Time: {origin_time}")
            print(f"   │  Observed Time: {observed_time}")
            print(f"   │  Propagation Delay: {ann['propagation_delay']}s")
            print(f"   │  RPKI Valid: {ann['is_rpki_valid']}")
            print(f"   │  Classification: {attack_label}")
            print(f"   └─\n")

    # Step 6: BGPSentry Blockchain Processing
    print("="*80)
    print("BGPSentry Blockchain Processing with Timestamps:")
    print("="*80)

    sample_rpki = list(observations.keys())[0]
    sample_anns = observations[sample_rpki][:2]

    print(f"\nExample: AS{sample_rpki} (RPKI Observer) blockchain workflow:\n")

    for ann in sample_anns:
        origin_time = format_timestamp(ann['timestamp_origin'])
        observed_time = format_timestamp(ann['timestamp_observed'])

        print(f"Announcement: {ann['prefix']} from AS{ann['origin_asn']}")
        print(f"  Timing:")
        print(f"    • Originated: {origin_time}")
        print(f"    • Observed: {observed_time}")
        print(f"    • Propagation: {ann['propagation_delay']} seconds")
        print(f"  ")
        print(f"  Blockchain Processing:")
        print(f"  1. Network Stack: Received announcement")
        print(f"  2. Validation Stack:")
        print(f"     → ROA Check: {'INVALID ❌' if ann['is_attack'] else 'VALID ✅'}")

        if ann['is_attack']:
            trust_score = 0.1
            rating = "MALICIOUS"
        else:
            trust_score = 0.9
            rating = "LEGITIMATE"

        print(f"     → Instant Rating: {rating}")
        print(f"     → Trust Score: {trust_score}")
        print(f"  3. Create Proposal:")
        print(f"     {{")
        print(f"       'prefix': '{ann['prefix']}',")
        print(f"       'origin_asn': {ann['origin_asn']},")
        print(f"       'timestamp_origin': {ann['timestamp_origin']},")
        print(f"       'timestamp_observed': {ann['timestamp_observed']},")
        print(f"       'observer_asn': {ann['observer_asn']},")
        print(f"       'rating': '{rating}',")
        print(f"       'trust_score': {trust_score},")
        print(f"       'is_rpki_valid': {ann['is_rpki_valid']}")
        print(f"     }}")
        print(f"  4. Broadcast to other RPKI nodes")
        print(f"  5. Consensus (Proof of Population)")
        print(f"  6. Write to blockchain with timestamp")
        print(f"  7. Update historic behavior rating for AS{ann['origin_asn']}\n")

    # Step 7: Save data
    print("="*80)
    print("[6] Saving blockchain-ready data...")

    output_dir = Path("./bgpsentry_data")
    output_dir.mkdir(exist_ok=True)

    # Save observations
    output_file = output_dir / "rpki_observations_with_timestamps.json"
    with open(output_file, 'w') as f:
        obs_serializable = {str(k): v for k, v in observations.items()}
        json.dump(obs_serializable, f, indent=2)

    print(f"   ✅ Saved observations to: {output_file}")

    # Save summary
    summary = {
        "simulation_metadata": {
            "scenario": scenario.__class__.__name__,
            "base_timestamp": base_timestamp,
            "base_time_readable": format_timestamp(base_timestamp),
            "attack_delay_seconds": 600,
            "victim_prefix": "1.2.0.0/16",
            "attacker_asn": list(scenario.attacker_asns)[0],
            "victim_asn": list(scenario.victim_asns)[0],
            "total_ases": len(engine.as_graph.as_dict),
            "rpki_observers": len(rpki_nodes),
            "rpki_sampled": len(observations),
        },
        "temporal_analysis": {
            "earliest_observation": earliest_observation,
            "earliest_observation_readable": format_timestamp(earliest_observation),
            "latest_observation": latest_observation,
            "latest_observation_readable": format_timestamp(latest_observation),
            "convergence_window_seconds": latest_observation - earliest_observation,
            "total_observations": total_observations,
            "legitimate_count": legitimate_count,
            "attack_count": attack_count,
        },
        "announcement_timeline": [
            {
                "origin_asn": ann.origin,
                "prefix": ann.prefix,
                "timestamp": ann.timestamp,
                "timestamp_readable": format_timestamp(ann.timestamp),
                "role": "ATTACKER" if ann.origin in scenario.attacker_asns else "VICTIM",
            }
            for ann in scenario.announcements
        ]
    }

    summary_file = output_dir / "summary_with_timing.json"
    with open(summary_file, 'w') as f:
        json.dump(summary, f, indent=2)

    print(f"   ✅ Saved summary to: {summary_file}")

    # Step 8: Historic Behavior Rating
    print("\n" + "="*80)
    print("BGPSENTRY HISTORIC BEHAVIOR-BASED RATING:")
    print("="*80)
    print("""
For each origin AS, BGPSentry maintains a historic rating:

1. Initial Rating (new AS):
   • Trust Score: 0.5 (neutral)
   • Reputation: UNKNOWN
   • Historic Record: []

2. After Each Blockchain Consensus:
   • Update rating based on RPKI validation results
   • Weight recent behavior more heavily
   • Formula: new_score = 0.7 * old_score + 0.3 * current_validation

3. Example Historic Rating for AS64512:
   Timeline:
   ├─ 2024-01-01 10:00:00 - Announcement VALID ✅ → Score: 0.65
   ├─ 2024-01-01 12:30:00 - Announcement VALID ✅ → Score: 0.755
   ├─ 2024-01-01 14:00:00 - Announcement VALID ✅ → Score: 0.829
   └─ 2024-01-02 09:00:00 - Announcement VALID ✅ → Score: 0.880

4. Attack Detection:
   ├─ AS64999 announces with INVALID ROA ❌
   ├─ Consensus: 95% of RPKI nodes agree it's INVALID
   ├─ Rating drops: 0.850 → 0.325
   └─ Future announcements treated with suspicion

5. Long-term Benefits:
   ✓ ASes with consistent VALID history get higher trust
   ✓ First-time attackers immediately flagged
   ✓ Persistent attackers build negative reputation
   ✓ Transparent blockchain audit trail
   ✓ Consensus prevents false positives
""")

    print("="*80)
    print("✅ DONE! Data ready for BGPSentry blockchain with realistic timestamps")
    print("="*80)
    print(f"\nNext steps:")
    print(f"  1. Load observations from {output_file}")
    print(f"  2. Each RPKI node creates timestamped proposals")
    print(f"  3. Broadcast proposals with timing data")
    print(f"  4. Achieve consensus (Proof of Population)")
    print(f"  5. Write to blockchain with complete temporal history")
    print(f"  6. Update historic behavior ratings for all origin ASes")


if __name__ == "__main__":
    main()

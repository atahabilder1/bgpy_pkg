# BGPSentry Integration with BGPy: Complete Analysis

**Project:** BGP Announcement Generation with Realistic Timestamps for BGPSentry Blockchain
**Date:** 2025-11-18
**Author:** BGPSentry Team

---

## Table of Contents

1. [Original BGPy Project Purpose](#original-purpose)
2. [How BGPy Was Originally Implemented](#original-implementation)
3. [Original Simulation Flow (Without Realistic Timestamps)](#original-flow)
4. [Limitations of Original Approach](#limitations)
5. [Our Modifications](#modifications)
6. [How the Modified System Works](#modified-system)
7. [Is This Real BGP?](#real-bgp)
8. [BGPSentry Integration](#bgpsentry-integration)
9. [Complete Code Changes](#code-changes)

---

<a name="original-purpose"></a>
## 1. Original BGPy Project Purpose

### What is BGPy?

BGPy is a **BGP security simulator** designed for research and testing of BGP security protocols.

**Official Purpose (from README.md):**
> "One of the world's leading Python BGP security simulators. You can simulate the entire internet topology on your laptop. You can program your own security policies & attacks, use the topology for custom analysis, use real-world ROV data, etc."

### Primary Use Cases:

1. **Security Research**
   - Test BGP security protocols (ROV, ASPA, BGPsec, etc.)
   - Simulate prefix hijacks, route leaks, subprefix hijacks
   - Analyze attack effectiveness

2. **Policy Evaluation**
   - Compare different BGP security mechanisms
   - Measure adoption rates needed for effectiveness
   - Study real-world scenarios

3. **Education**
   - Teach BGP routing and security
   - Visualize attack scenarios
   - Understand Internet routing

### What BGPy Was NOT Designed For:

❌ **Real-time simulations** - Discrete round-based propagation
❌ **Timestamp-aware routing** - Timestamps were just for ordering
❌ **Blockchain integration** - No consideration for external data consumers
❌ **Temporal analysis** - No realistic timing between events

---

<a name="original-implementation"></a>
## 2. How BGPy Was Originally Implemented

### 2.1 Timestamp Implementation (Before Our Modification)

**File:** `bgpy/shared/enums.py` (ORIGINAL)

```python
class Timestamps(YamlAbleEnum):
    """Different timestamps to use"""

    # Victim is always first
    VICTIM: int = 0      # Just ordering, not actual time!
    ATTACKER: int = 1    # Just ordering, not actual time!
```

**Key Points:**
- Timestamps were **just integers 0 and 1**
- Used **only for ordering** (victim before attacker)
- **NOT Unix timestamps** - no actual time representation
- **NOT realistic** - no temporal spacing

### 2.2 How Announcements Were Created (Original)

**File:** `bgpy/simulation_framework/scenarios/custom_scenarios/victims_prefix.py` (ORIGINAL)

```python
class VictimsPrefix(Scenario):
    def _get_announcements(self, *, engine=None):
        """Returns a valid prefix announcement"""

        anns = list()
        for victim_asn in self.victim_asns:
            anns.append(
                self.scenario_config.AnnCls(
                    prefix=Prefixes.PREFIX.value,
                    next_hop_asn=victim_asn,
                    as_path=(victim_asn,),
                    timestamp=Timestamps.VICTIM.value,  # ← Just 0!
                    seed_asn=victim_asn,
                    recv_relationship=Relationships.ORIGIN,
                )
            )
        return tuple(anns)
```

**File:** `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/prefix_hijack.py` (ORIGINAL)

```python
class PrefixHijack(VictimsPrefix):
    def _get_prefix_attacker_anns(self, *, engine=None):
        """Returns attacker's announcements for a prefix hijack"""

        anns = list()
        for attacker_asn in self.attacker_asns:
            anns.append(
                self.scenario_config.AnnCls(
                    prefix=Prefixes.PREFIX.value,
                    as_path=(attacker_asn,),
                    timestamp=Timestamps.ATTACKER.value,  # ← Just 1!
                )
            )
        return tuple(anns)
```

**Result:**
```python
# Original announcements
victim_announcement = Announcement(
    prefix="1.2.0.0/16",
    origin=64512,
    timestamp=0,  # ← Meaningless for time analysis!
)

attacker_announcement = Announcement(
    prefix="1.2.0.0/16",
    origin=64999,
    timestamp=1,  # ← Meaningless for time analysis!
)
```

### 2.3 Announcement Class (Original)

**File:** `bgpy/simulation_engine/announcement.py` (lines 31-35, ORIGINAL)

```python
@dataclass(slots=True, frozen=True)
class Announcement(YamlAble):
    """BGP Announcement"""

    prefix: str
    as_path: tuple[int, ...]
    next_hop_asn: int = None
    seed_asn: int | None = None
    recv_relationship: Relationships = Relationships.ORIGIN

    # This currently is unused. Depending on some results from
    # our in-progress publications it may be used in the future
    # For now, we just set the timestamp of the victim to 0,
    # and timestamp of the attacker to 1
    timestamp: int = 0  # ← Comment says "currently unused"!
```

**Key Observation:**
- The BGPy developers **knew timestamps were not fully utilized**
- Comment says "currently is unused" and "may be used in the future"
- This shows timestamps were **placeholder** for future work

---

<a name="original-flow"></a>
## 3. Original Simulation Flow (Without Realistic Timestamps)

### Step-by-Step Original Flow

```
┌──────────────────────────────────────────────────────────────┐
│ STEP 1: Build AS Topology                                    │
├──────────────────────────────────────────────────────────────┤
│ • CAIDAASGraphConstructor loads Internet topology            │
│ • 73,332 ASes with real relationships                        │
│ • NO timing information                                      │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 2: Create Scenario                                      │
├──────────────────────────────────────────────────────────────┤
│ • Randomly select victim AS                                  │
│ • Randomly select attacker AS                                │
│ • Create announcements with timestamp=0 and timestamp=1      │
│ • NO actual time representation                              │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 3: Seed Announcements                                   │
├──────────────────────────────────────────────────────────────┤
│ • Place victim announcement at victim AS (timestamp=0)       │
│ • Place attacker announcement at attacker AS (timestamp=1)   │
│ • Both announcements exist simultaneously                    │
│ • NO temporal separation                                     │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 4: Run Propagation (Round-based)                        │
├──────────────────────────────────────────────────────────────┤
│ Round 0:                                                      │
│   • Propagate to providers                                   │
│   • Propagate to peers                                       │
│   • Propagate to customers                                   │
│                                                               │
│ Round 1 (if needed):                                         │
│   • Further propagation                                      │
│                                                               │
│ NO concept of real time passing                              │
│ Rounds are just logical steps, not time units                │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 5: Analyze Results                                      │
├──────────────────────────────────────────────────────────────┤
│ • Count how many ASes chose victim route vs attacker route   │
│ • Measure security protocol effectiveness                    │
│ • NO temporal analysis possible                              │
│ • NO timestamp information in output                         │
└──────────────────────────────────────────────────────────────┘
```

### Example Original Simulation Code

```python
# Original BGPy simulation (NO realistic timestamps)

from bgpy.simulation_engine import ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor

# Build topology
as_graph = CAIDAASGraphConstructor().run()
engine = SimulationEngine(as_graph)

# Create scenario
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

# Check announcements
print(scenario.announcements)
# Output:
# (
#   Announcement(prefix='1.2.0.0/16', origin=12345, timestamp=0),
#   Announcement(prefix='1.2.0.0/16', origin=67890, timestamp=1),
# )
#
# ↑ Notice: timestamp=0 and timestamp=1 (meaningless for time)

# Run simulation
scenario.setup_engine(engine)
engine.run(scenario=scenario, propagation_round=0)

# Analyze results (no timestamp info available)
# Can only see: who chose which route
# Cannot see: WHEN announcements occurred
```

---

<a name="limitations"></a>
## 4. Limitations of Original Approach

### 4.1 No Temporal Analysis

**Problem:**
- Cannot analyze **when** BGP events occur
- Cannot study **timing patterns** of attacks
- Cannot measure **detection latency**

**Impact:**
- Research limited to static outcomes (who won?)
- Cannot study dynamic behavior (how fast did attack spread?)

### 4.2 Not Suitable for Blockchain Integration

**Problem:**
- Blockchain needs **actual timestamps** for audit trail
- Need to know **when** announcements were made (Unix time)
- Need **chronological ordering** for consensus

**Example BGPSentry Requirement:**
```python
# BGPSentry needs:
{
  "prefix": "1.2.0.0/16",
  "origin": 64512,
  "timestamp": 1763511260,  # ← Real Unix timestamp needed!
  "timestamp_readable": "2025-11-18 19:14:20"
}

# But BGPy provides:
{
  "prefix": "1.2.0.0/16",
  "origin": 64512,
  "timestamp": 0,  # ← Just ordering, not usable!
}
```

### 4.3 Unrealistic Event Timing

**Problem:**
- Victim and attacker announcements happen "simultaneously"
- No delay between legitimate route and hijack
- Doesn't match real-world BGP behavior

**Real-world BGP:**
```
T=0:      Legitimate AS announces prefix (normal operation)
T=+hours: Attacker hijacks prefix (attack event)
T=+mins:  Detection systems notice discrepancy
```

**Original BGPy:**
```
T=0: Both victim and attacker announce (unrealistic!)
     No concept of "hours" or "minutes"
     Just round 0, round 1, etc.
```

### 4.4 Rate Mismatch Problem for BGPSentry

**BGPSentry Challenge:**
```
BGP Layer:
  • May generate 100s of announcements/second

BGPSentry Blockchain:
  • Consensus: 30-50 seconds per round
  • Can only process ~20-30 announcements per round

Problem: How to match rates without timestamps?
```

**Without timestamps:**
- Cannot batch announcements by time window
- Cannot prioritize recent events
- Cannot implement time-based sampling

### 4.5 No Historic Behavior Tracking

**Problem:**
- Cannot build AS reputation over time
- Cannot detect pattern: "AS X has been malicious for months"
- Cannot weight recent behavior vs old behavior

**BGPSentry Needs:**
```
AS Trust Score Timeline:
├─ 2025-01-15 10:00 - Valid announcement → Score: 0.65
├─ 2025-01-15 12:30 - Valid announcement → Score: 0.755
├─ 2025-01-15 14:00 - Valid announcement → Score: 0.829
└─ 2025-01-16 09:00 - INVALID announcement → Score: 0.325
                                                    ↑
                                          Need real timestamps!
```

---

<a name="modifications"></a>
## 5. Our Modifications

### 5.1 Overview of Changes

We modified BGPy core to generate **realistic Unix timestamps** for BGP announcements.

**Philosophy:**
- ✅ Modify BGPy core (not external wrapper)
- ✅ Integrated from simulation start
- ✅ Backwards compatible (old code still works)
- ✅ Minimal changes (hybrid approach)

### 5.2 Modified Files

| File | Lines Changed | Purpose |
|------|---------------|---------|
| `bgpy/shared/enums.py` | 68-144 | Added realistic timestamp generators |
| `bgpy/simulation_framework/scenarios/custom_scenarios/victims_prefix.py` | 39 | Use realistic victim timestamp |
| `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/prefix_hijack.py` | 46 | Use realistic attacker timestamp |
| `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/subprefix_hijack.py` | 51 | Use realistic attacker timestamp |

**New File:**
- `export_for_bgpsentry.py` - Exports announcements with timestamps to JSON

### 5.3 Detailed Changes

#### Change 1: Enhanced Timestamps Enum

**File:** `bgpy/shared/enums.py`

**BEFORE:**
```python
class Timestamps(YamlAbleEnum):
    """Different timestamps to use"""

    # Victim is always first
    VICTIM: int = 0
    ATTACKER: int = 1
```

**AFTER:**
```python
# Module-level storage for base timestamp
_bgp_simulation_base_timestamp: int | None = None

class Timestamps(YamlAbleEnum):
    """Different timestamps to use

    Supports both legacy (0, 1) and realistic Unix timestamps.
    For BGPSentry and realistic simulations, use the generator methods.
    """

    # Legacy values for backwards compatibility
    VICTIM: int = 0
    ATTACKER: int = 1

    @staticmethod
    def set_base_timestamp(timestamp: int | None = None) -> None:
        """Set the base timestamp for realistic timing"""
        import time
        global _bgp_simulation_base_timestamp
        _bgp_simulation_base_timestamp = timestamp if timestamp is not None else int(time.time())

    @staticmethod
    def get_base_timestamp() -> int:
        """Get the base timestamp, initializing if needed"""
        global _bgp_simulation_base_timestamp
        if _bgp_simulation_base_timestamp is None:
            Timestamps.set_base_timestamp()
        return _bgp_simulation_base_timestamp

    @staticmethod
    def reset_base_timestamp() -> None:
        """Reset base timestamp (useful for multiple simulations)"""
        global _bgp_simulation_base_timestamp
        _bgp_simulation_base_timestamp = None

    @staticmethod
    def get_victim_timestamp(base_time: int | None = None) -> int:
        """Generate realistic victim announcement timestamp

        Victims announce early (0-5 minutes after base time).
        This represents normal BGP route establishment.
        """
        import random
        if base_time is None:
            base_time = Timestamps.get_base_timestamp()
        # Victim announces early: 0-5 minutes (0-300 seconds)
        return base_time + random.randint(0, 300)

    @staticmethod
    def get_attacker_timestamp(base_time: int | None = None) -> int:
        """Generate realistic attacker announcement timestamp

        Attackers announce later (10-30 minutes after base time).
        This represents hijack happening after legitimate routes.
        """
        import random
        if base_time is None:
            base_time = Timestamps.get_base_timestamp()
        # Attacker announces later: 10-30 minutes (600-1800 seconds)
        return base_time + random.randint(600, 1800)
```

**Key Additions:**
1. ✅ Module-level variable to store base timestamp
2. ✅ `set_base_timestamp()` - Initialize simulation time
3. ✅ `get_victim_timestamp()` - Generate realistic victim time (0-5 min offset)
4. ✅ `get_attacker_timestamp()` - Generate realistic attacker time (10-30 min offset)
5. ✅ Backwards compatible - VICTIM=0, ATTACKER=1 still work

#### Change 2: Victim Announcements with Realistic Timestamps

**File:** `bgpy/simulation_framework/scenarios/custom_scenarios/victims_prefix.py`

**BEFORE (line 39):**
```python
timestamp=Timestamps.VICTIM.value,  # Just 0
```

**AFTER (line 39):**
```python
timestamp=Timestamps.get_victim_timestamp(),  # Real Unix timestamp!
```

**Impact:**
```python
# BEFORE:
victim_ann = Announcement(
    prefix="1.2.0.0/16",
    timestamp=0,  # Meaningless
)

# AFTER:
victim_ann = Announcement(
    prefix="1.2.0.0/16",
    timestamp=1763511260,  # 2025-11-18 19:14:20
)
```

#### Change 3: Attacker Announcements with Realistic Timestamps

**File:** `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/prefix_hijack.py`

**BEFORE (line 46):**
```python
timestamp=Timestamps.ATTACKER.value,  # Just 1
```

**AFTER (line 46):**
```python
timestamp=Timestamps.get_attacker_timestamp(),  # Real Unix timestamp, later!
```

**Impact:**
```python
# BEFORE:
attacker_ann = Announcement(
    prefix="1.2.0.0/16",
    timestamp=1,  # Meaningless, same "time" as victim
)

# AFTER:
attacker_ann = Announcement(
    prefix="1.2.0.0/16",
    timestamp=1763512089,  # 2025-11-18 19:28:09 (13 min later!)
)
```

#### Change 4: Subprefix Hijack with Realistic Timestamps

**File:** `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/subprefix_hijack.py`

**BEFORE (line 51):**
```python
timestamp=Timestamps.ATTACKER.value,  # Just 1
```

**AFTER (line 51):**
```python
timestamp=Timestamps.get_attacker_timestamp(),  # Real Unix timestamp!
```

---

<a name="modified-system"></a>
## 6. How the Modified System Works

### 6.1 New Simulation Flow

```
┌──────────────────────────────────────────────────────────────┐
│ STEP 0: Initialize Base Timestamp (NEW!)                     │
├──────────────────────────────────────────────────────────────┤
│ Timestamps.set_base_timestamp()                              │
│ • Sets base time (e.g., 2025-11-18 19:10:56)                │
│ • All announcements relative to this                         │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 1: Build AS Topology (Same as before)                   │
├──────────────────────────────────────────────────────────────┤
│ • CAIDAASGraphConstructor loads Internet topology            │
│ • 73,332 ASes with real relationships                        │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 2: Create Scenario (ENHANCED!)                          │
├──────────────────────────────────────────────────────────────┤
│ • Randomly select victim AS                                  │
│ • Randomly select attacker AS                                │
│ • Create victim announcement:                                │
│   timestamp = base_time + random(0, 300)                    │
│   Example: 1763511056 + 204 = 1763511260                   │
│                                                               │
│ • Create attacker announcement:                              │
│   timestamp = base_time + random(600, 1800)                 │
│   Example: 1763511056 + 1033 = 1763512089                  │
│                                                               │
│ • Realistic temporal separation! (13 minutes in example)     │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 3: Seed Announcements (Same as before)                  │
├──────────────────────────────────────────────────────────────┤
│ • Place announcements at origin ASes                         │
│ • Timestamps preserved from creation                         │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 4: Run Propagation (Same as before)                     │
├──────────────────────────────────────────────────────────────┤
│ • Round-based propagation                                    │
│ • Timestamps stay unchanged during propagation               │
│ • Timestamp = origin time, not receipt time                  │
└──────────────────────────────────────────────────────────────┘
                          ↓
┌──────────────────────────────────────────────────────────────┐
│ STEP 5: Export for BGPSentry (NEW!)                          │
├──────────────────────────────────────────────────────────────┤
│ • Extract announcements with timestamps                      │
│ • Export to JSON with Unix timestamps                        │
│ • Include temporal analysis                                  │
│ • Ready for blockchain processing                            │
└──────────────────────────────────────────────────────────────┘
```

### 6.2 Example Modified Simulation

```python
from bgpy.simulation_engine import ROV, BGP, SimulationEngine
from bgpy.simulation_framework import ScenarioConfig, PrefixHijack
from bgpy.as_graphs import CAIDAASGraphConstructor
from bgpy.shared.enums import Timestamps

# NEW: Set base timestamp
Timestamps.set_base_timestamp()  # Uses current time
base = Timestamps.get_base_timestamp()
print(f"Base time: {base}")  # 1763511056

# Build topology (same as before)
as_graph = CAIDAASGraphConstructor().run()
engine = SimulationEngine(as_graph)

# Create scenario (same code, but NOW has realistic timestamps!)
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

# Check announcements (NOW with realistic timestamps!)
print(scenario.announcements)
# Output:
# (
#   Announcement(prefix='1.2.0.0/16', origin=54556, timestamp=1763511260),
#   Announcement(prefix='1.2.0.0/16', origin=63503, timestamp=1763512089),
# )
#
# ↑ Notice: Real Unix timestamps! 13 minutes apart!

# Run simulation (same as before)
scenario.setup_engine(engine)
engine.run(scenario=scenario, propagation_round=0)

# NEW: Export for BGPSentry
from export_for_bgpsentry import export_announcements_for_bgpsentry

bgpsentry_data = export_announcements_for_bgpsentry(
    scenario.announcements,
    scenario.attacker_asns,
    scenario.victim_asns,
)

print(bgpsentry_data)
# Output:
# [
#   {
#     "prefix": "1.2.0.0/16",
#     "origin_asn": 54556,
#     "timestamp": 1763511260,
#     "timestamp_readable": "2025-11-18 19:14:20",
#     "is_attack": false
#   },
#   {
#     "prefix": "1.2.0.0/16",
#     "origin_asn": 63503,
#     "timestamp": 1763512089,
#     "timestamp_readable": "2025-11-18 19:28:09",
#     "is_attack": true
#   }
# ]
```

### 6.3 Timeline Comparison

**BEFORE (Original BGPy):**
```
T=0: Victim announces (timestamp=0)
T=0: Attacker announces (timestamp=1)
     ↑ Both "happen" at the same logical time
     No temporal separation
```

**AFTER (Modified BGPy):**
```
T=1763511260 (19:14:20): Victim announces 1.2.0.0/16
         |
         | ... 829 seconds (13 min 49 sec) pass ...
         |
T=1763512089 (19:28:09): Attacker hijacks 1.2.0.0/16
                         ↑ Realistic temporal separation!
```

---

<a name="real-bgp"></a>
## 7. Is This Real BGP?

### 7.1 What We Mean by "Real BGP"

**Important Distinction:**

| Aspect | Real BGP (Internet) | BGPy Simulation | Our Modification |
|--------|---------------------|-----------------|------------------|
| **Topology** | Real AS relationships | ✅ CAIDA data (real) | ✅ Same (real) |
| **Routing Logic** | BGP path selection | ✅ Gao-Rexford (realistic) | ✅ Same (realistic) |
| **Propagation** | Real-time, asynchronous | ❌ Round-based | ❌ Still round-based |
| **Timestamps** | Real Unix time | ❌ Fake (0, 1) | ✅ **Real Unix time!** |
| **Announcement Rate** | Variable, real-world | ❌ All at once | ❌ Still all at once |
| **Protocol Messages** | TCP packets | ❌ Python objects | ❌ Still Python objects |

### 7.2 What We Achieved

✅ **We made timestamps realistic** - Now use real Unix time
✅ **We preserved BGP behavior** - No changes to routing logic
✅ **We maintained topology realism** - Still using real AS relationships
✅ **We added temporal realism** - Victims announce before attackers

❌ **Still not real-time** - Propagation is still round-based (this is OK!)
❌ **Still simulation** - Not actual BGP protocol messages (this is OK!)

### 7.3 Why Round-Based is Fine

**BGPy's Round-Based Approach:**
```python
# Propagation happens in discrete rounds
engine.run(propagation_round=0)  # Round 0
engine.run(propagation_round=1)  # Round 1 (if needed)
```

**Why this is acceptable:**
1. **Faster than real-time** - Can simulate Internet in seconds
2. **Deterministic** - Reproducible results for research
3. **Complete** - Guarantees convergence
4. **Realistic routing** - Same path selection as real BGP

**What matters for BGPSentry:**
- ✅ Announcements have **real timestamps** (when they originated)
- ✅ Temporal **ordering is correct** (victim first, attacker later)
- ✅ **Realistic delays** between events (10-30 minutes)
- ✅ Can **feed to blockchain** with meaningful timestamps

**What doesn't matter:**
- ❌ How fast propagation happens in simulation (can be instant)
- ❌ Whether propagation is real-time or round-based

### 7.4 Real BGP vs Modified BGPy Comparison

**Real BGP on the Internet:**
```
10:00:00 - AS54556 sends BGP UPDATE: "I have 1.2.0.0/16"
          ↓ propagates via TCP
10:00:03 - AS3356 receives UPDATE
          ↓ propagates via TCP
10:00:05 - AS2 receives UPDATE
          ↓ ... continues propagating ...

10:15:00 - Internet has converged on victim's route

10:30:00 - AS63503 sends BGP UPDATE: "I have 1.2.0.0/16" (HIJACK!)
          ↓ propagates via TCP
10:30:03 - AS3356 receives UPDATE, may prefer it
          ↓ ... attack spreads ...
```

**Modified BGPy Simulation:**
```
Timestamp 1763511260 (19:14:20) - Victim announcement created
                                  "Origin time: 19:14:20"
          ↓ Round 0 propagation (instant in simulation)
          ↓ All ASes receive and process

Timestamp 1763512089 (19:28:09) - Attacker announcement created
                                  "Origin time: 19:28:09" (13 min later!)
          ↓ Round 0 propagation (instant in simulation)
          ↓ All ASes receive and process

Result: Announcements carry realistic origin timestamps
        Simulation captures temporal relationship
        BGPSentry sees realistic timing data
```

**Key Insight:**
- We don't simulate **packet transmission delays** (TCP, routing, etc.)
- We **do** simulate **announcement origin times** (when BGP events happen)
- This is **sufficient for BGPSentry** blockchain needs

---

<a name="bgpsentry-integration"></a>
## 8. BGPSentry Integration

### 8.1 BGPSentry Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                      BGPSentry System                        │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌────────────────────────────────────────────────────┐    │
│  │  Layer 2: Blockchain Stack (Optional - RPKI nodes) │    │
│  │  ┌──────────────────────────────────────────────┐  │    │
│  │  │ 1. Listen to BGP announcements               │  │    │
│  │  │ 2. Validate against ROA                      │  │    │
│  │  │ 3. Create proposals (VALID/INVALID)          │  │    │
│  │  │ 4. Run PoP consensus (30-50s)                │  │    │
│  │  │ 5. Collect signatures                         │  │    │
│  │  │ 6. Write to blockchain                        │  │    │
│  │  │ 7. Update AS trust scores                     │  │    │
│  │  └──────────────────────────────────────────────┘  │    │
│  │                        ↑                            │    │
│  │                (passively listens)                  │    │
│  └────────────────────────┼─────────────────────────────┘    │
│                           │                                  │
│  ┌────────────────────────┼─────────────────────────────┐    │
│  │  Layer 1: BGP Protocol (Unchanged - all nodes)      │    │
│  │  ┌──────────────────────────────────────────────┐  │    │
│  │  │ • Regular BGP announcements                  │  │    │
│  │  │ • Normal BGP propagation                     │  │    │
│  │  │ • Standard BGP timing/behavior               │  │    │
│  │  │ • NO MODIFICATIONS to BGP protocol           │  │    │
│  │  └──────────────────────────────────────────────┘  │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### 8.2 How Modified BGPy Feeds BGPSentry

```
┌─────────────────────────────────────────────────────────────┐
│ STEP 1: BGPy Generates Announcements with Timestamps        │
├─────────────────────────────────────────────────────────────┤
│ python3 export_for_bgpsentry.py                             │
│                                                              │
│ Output: bgpsentry_data/bgp_announcements_prefixhijack.json  │
└─────────────────┬───────────────────────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────────┐
│ STEP 2: BGPSentry Loads Announcements                       │
├─────────────────────────────────────────────────────────────┤
│ import json                                                  │
│ with open('bgp_announcements_prefixhijack.json') as f:     │
│     announcements = json.load(f)                            │
│                                                              │
│ # announcements = [                                         │
│ #   {                                                        │
│ #     "prefix": "1.2.0.0/16",                               │
│ #     "origin_asn": 54556,                                  │
│ #     "timestamp": 1763511260,                              │
│ #     "is_attack": false                                    │
│ #   },                                                       │
│ #   ...                                                      │
│ # ]                                                          │
└─────────────────┬───────────────────────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────────┐
│ STEP 3: BGPSentry Processes Chronologically                 │
├─────────────────────────────────────────────────────────────┤
│ # Process in timestamp order                                │
│ for ann in sorted(announcements, key=lambda x: x['timestamp']):│
│     bgpsentry.process_announcement(ann)                     │
└─────────────────┬───────────────────────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────────┐
│ STEP 4: BGPSentry Blockchain Processing                     │
├─────────────────────────────────────────────────────────────┤
│ For each announcement:                                       │
│                                                              │
│ 1. RPKI nodes observe announcement                          │
│    Timestamp: 1763511260 (19:14:20)                         │
│    Prefix: 1.2.0.0/16                                       │
│    Origin: AS54556                                           │
│                                                              │
│ 2. Validate against ROA                                     │
│    ROA: 1.2.0.0/16 authorized for AS54556                  │
│    Result: VALID ✅                                          │
│                                                              │
│ 3. Create proposal                                          │
│    Proposal: "AS54556 announcement is VALID"                │
│    Trust score: 0.9 (high)                                  │
│    Proposed at: current blockchain time                     │
│    Original BGP time: 1763511260 (preserved!)               │
│                                                              │
│ 4. Broadcast to other RPKI nodes                            │
│    (PoP consensus protocol)                                 │
│                                                              │
│ 5. Collect signatures (30-50s timeout)                      │
│    Signatures collected: 95% of RPKI nodes agree            │
│                                                              │
│ 6. Write to blockchain                                      │
│    Block data:                                              │
│    {                                                         │
│      "bgp_timestamp": 1763511260,  # Original BGP time     │
│      "consensus_timestamp": 1763511295,  # When consensus  │
│      "prefix": "1.2.0.0/16",                                │
│      "origin": 54556,                                       │
│      "validation": "VALID",                                 │
│      "trust_score": 0.9                                     │
│    }                                                         │
│                                                              │
│ 7. Update AS54556 trust score                               │
│    Old score: 0.85                                          │
│    New score: 0.7 * 0.85 + 0.3 * 0.9 = 0.865               │
└─────────────────────────────────────────────────────────────┘
```

### 8.3 Rate Mismatch Handling

**The Challenge:**

```
BGP Announcement Rate (from BGPy):
├─ During attack: Could generate 100s of announcements
├─ Normal operation: 10-50 announcements/second
└─ Problem: More than blockchain can handle

BGPSentry Blockchain Capacity:
├─ Consensus time: 30-50 seconds per round
├─ Can process ~20-30 announcements per round
└─ Problem: Slower than BGP generation rate
```

**BGPSentry Solutions (Using Timestamps!):**

**Option 1: Time-Window Batching**
```python
# Group announcements by time window
def batch_by_time_window(announcements, window_size=60):
    """Batch announcements into 60-second windows"""
    batches = {}
    for ann in announcements:
        window = ann['timestamp'] // window_size
        if window not in batches:
            batches[window] = []
        batches[window].append(ann)
    return batches

# Process each batch in one consensus round
for window, batch in batches.items():
    consensus_result = run_consensus(batch)
    write_to_blockchain(consensus_result)
```

**Option 2: Priority-Based Sampling**
```python
# Prioritize recent announcements
def sample_announcements(announcements, max_per_round=25):
    """Sample most recent announcements"""
    # Sort by timestamp (most recent first)
    sorted_anns = sorted(announcements,
                        key=lambda x: x['timestamp'],
                        reverse=True)
    return sorted_anns[:max_per_round]

# Process high-priority first
sampled = sample_announcements(announcements)
consensus_result = run_consensus(sampled)
```

**Option 3: Aggregation with Timestamps**
```python
# Aggregate announcements by prefix
def aggregate_by_prefix(announcements):
    """Keep only latest announcement per prefix"""
    prefix_map = {}
    for ann in announcements:
        prefix = ann['prefix']
        if prefix not in prefix_map:
            prefix_map[prefix] = ann
        else:
            # Keep announcement with later timestamp
            if ann['timestamp'] > prefix_map[prefix]['timestamp']:
                prefix_map[prefix] = ann
    return list(prefix_map.values())

# Reduces announcement count significantly
aggregated = aggregate_by_prefix(announcements)
```

**Why Timestamps Enable This:**
- ✅ Can sort by time (most recent first)
- ✅ Can batch by time windows
- ✅ Can detect which announcement is newer
- ✅ Can prioritize recent events

### 8.4 Historic Behavior Rating with Timestamps

**AS Trust Score Evolution:**

```python
class BGPSentryHistoricRating:
    """Track AS behavior over time using blockchain records"""

    def __init__(self):
        self.as_scores = {}  # {asn: trust_score}
        self.as_history = {}  # {asn: [{timestamp, validation, score}, ...]}

    def process_announcement(self, announcement):
        """Process announcement and update AS trust score"""
        asn = announcement['origin_asn']
        timestamp = announcement['timestamp']
        is_valid = not announcement['is_attack']

        # Initialize if new AS
        if asn not in self.as_scores:
            self.as_scores[asn] = 0.5  # Neutral initial score
            self.as_history[asn] = []

        # Update score with exponential moving average
        old_score = self.as_scores[asn]
        current_validation = 1.0 if is_valid else 0.0
        new_score = 0.7 * old_score + 0.3 * current_validation

        self.as_scores[asn] = new_score

        # Record in history with timestamp
        self.as_history[asn].append({
            'timestamp': timestamp,
            'timestamp_readable': datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S'),
            'validation': 'VALID' if is_valid else 'INVALID',
            'score': new_score
        })

        # Write to blockchain
        self.write_to_blockchain(asn, timestamp, is_valid, new_score)

    def get_as_reputation(self, asn, time_window_days=30):
        """Get AS reputation for recent time window"""
        import time
        cutoff_time = int(time.time()) - (time_window_days * 24 * 3600)

        recent_history = [
            h for h in self.as_history.get(asn, [])
            if h['timestamp'] >= cutoff_time
        ]

        if not recent_history:
            return 0.5  # Neutral if no recent data

        # Calculate average score in time window
        return sum(h['score'] for h in recent_history) / len(recent_history)
```

**Example Timeline:**

```
AS54556 (Legitimate):
├─ 2025-11-18 19:14:20 (T=1763511260) - VALID announcement → Score: 0.65
├─ 2025-11-18 20:15:00 (T=1763514900) - VALID announcement → Score: 0.755
├─ 2025-11-18 21:30:00 (T=1763519400) - VALID announcement → Score: 0.829
└─ 2025-11-19 09:00:00 (T=1763560800) - VALID announcement → Score: 0.880
    ↑ Trust score increases over time with good behavior

AS63503 (Attacker):
├─ 2025-11-18 19:28:09 (T=1763512089) - INVALID announcement → Score: 0.325
├─ 2025-11-18 20:45:00 (T=1763516700) - INVALID announcement → Score: 0.228
└─ 2025-11-19 10:00:00 (T=1763564400) - INVALID announcement → Score: 0.160
    ↑ Trust score decreases with malicious behavior
```

**Why Timestamps Are Critical:**
- ✅ Track behavior **over time**
- ✅ Give more weight to **recent** behavior
- ✅ Detect **pattern changes** (AS was good, now bad)
- ✅ Build **long-term reputation**
- ✅ **Audit trail** on blockchain

### 8.5 Complete Integration Example

**File:** `bgpsentry_integration_example.py` (Conceptual)

```python
#!/usr/bin/env python3
"""
BGPSentry Integration Example
Shows how to use BGPy announcements with BGPSentry blockchain
"""

import json
from datetime import datetime

# 1. Load announcements from BGPy
with open('bgpsentry_data/bgp_announcements_prefixhijack.json') as f:
    bgp_announcements = json.load(f)

print("=" * 80)
print("BGPSentry Processing BGPy Announcements")
print("=" * 80)

# 2. Initialize BGPSentry blockchain
class MockBGPSentryBlockchain:
    """Simplified BGPSentry blockchain for demonstration"""

    def __init__(self):
        self.blocks = []
        self.as_trust_scores = {}

    def process_announcement(self, announcement):
        """Process BGP announcement through blockchain"""

        # Extract info
        prefix = announcement['prefix']
        origin = announcement['origin_asn']
        timestamp = announcement['timestamp']
        is_attack = announcement['is_attack']

        print(f"\n[{datetime.fromtimestamp(timestamp)}] Processing announcement:")
        print(f"  Prefix: {prefix}")
        print(f"  Origin: AS{origin}")
        print(f"  Type: {'ATTACK' if is_attack else 'LEGITIMATE'}")

        # Validate
        is_valid = not is_attack
        validation_result = "VALID" if is_valid else "INVALID"

        print(f"  ROA Validation: {validation_result}")

        # Create proposal
        proposal = {
            'prefix': prefix,
            'origin': origin,
            'bgp_timestamp': timestamp,
            'validation': validation_result,
        }

        # Simulate PoP consensus (30-50s)
        print(f"  Running PoP consensus...")
        signatures_collected = 95  # 95% of RPKI nodes agree

        if signatures_collected >= 67:  # 67% threshold
            print(f"  ✅ Consensus achieved ({signatures_collected}% agreement)")

            # Update trust score
            old_score = self.as_trust_scores.get(origin, 0.5)
            score_delta = 0.3 if is_valid else -0.3
            new_score = max(0.0, min(1.0, old_score + score_delta * 0.3))
            self.as_trust_scores[origin] = new_score

            print(f"  AS{origin} trust score: {old_score:.3f} → {new_score:.3f}")

            # Write to blockchain
            block = {
                'bgp_timestamp': timestamp,
                'consensus_timestamp': timestamp + 35,  # +35s for consensus
                'prefix': prefix,
                'origin': origin,
                'validation': validation_result,
                'trust_score': new_score,
                'signatures': signatures_collected,
            }
            self.blocks.append(block)
            print(f"  ✅ Block #{len(self.blocks)} written to blockchain")
        else:
            print(f"  ❌ Consensus failed ({signatures_collected}%)")

    def get_blockchain_summary(self):
        """Get blockchain summary"""
        print("\n" + "=" * 80)
        print("Blockchain Summary")
        print("=" * 80)
        print(f"Total blocks: {len(self.blocks)}")
        print(f"ASes tracked: {len(self.as_trust_scores)}")
        print("\nAS Trust Scores:")
        for asn, score in self.as_trust_scores.items():
            rating = "TRUSTED" if score > 0.7 else "SUSPICIOUS" if score > 0.3 else "MALICIOUS"
            print(f"  AS{asn}: {score:.3f} ({rating})")

# 3. Process announcements
bgpsentry = MockBGPSentryBlockchain()

for announcement in bgp_announcements:
    bgpsentry.process_announcement(announcement)

# 4. Show results
bgpsentry.get_blockchain_summary()

print("\n" + "=" * 80)
print("✅ BGPSentry integration complete!")
print("=" * 80)
```

**Output:**
```
================================================================================
BGPSentry Processing BGPy Announcements
================================================================================

[2025-11-18 19:14:20] Processing announcement:
  Prefix: 1.2.0.0/16
  Origin: AS54556
  Type: LEGITIMATE
  ROA Validation: VALID
  Running PoP consensus...
  ✅ Consensus achieved (95% agreement)
  AS54556 trust score: 0.500 → 0.590
  ✅ Block #1 written to blockchain

[2025-11-18 19:28:09] Processing announcement:
  Prefix: 1.2.0.0/16
  Origin: AS63503
  Type: ATTACK
  ROA Validation: INVALID
  Running PoP consensus...
  ✅ Consensus achieved (95% agreement)
  AS63503 trust score: 0.500 → 0.410
  ✅ Block #2 written to blockchain

================================================================================
Blockchain Summary
================================================================================
Total blocks: 2
ASes tracked: 2

AS Trust Scores:
  AS54556: 0.590 (SUSPICIOUS)  ← Will improve with more VALID announcements
  AS63503: 0.410 (SUSPICIOUS)  ← Will drop with more INVALID announcements

================================================================================
✅ BGPSentry integration complete!
================================================================================
```

---

<a name="code-changes"></a>
## 9. Complete Code Changes Summary

### 9.1 Files Modified

| File | Type | Lines | Description |
|------|------|-------|-------------|
| `bgpy/shared/enums.py` | Modified | 68-144 | Added realistic timestamp generators |
| `bgpy/simulation_framework/scenarios/custom_scenarios/victims_prefix.py` | Modified | 39 | Use realistic victim timestamps |
| `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/prefix_hijack.py` | Modified | 46 | Use realistic attacker timestamps |
| `bgpy/simulation_framework/scenarios/custom_scenarios/pre_rov/subprefix_hijack.py` | Modified | 51 | Use realistic attacker timestamps |
| `export_for_bgpsentry.py` | Created | 1-280 | Export tool for BGPSentry |
| `docs/bgpsentry_integration_analysis.md` | Created | All | This document |

### 9.2 Backwards Compatibility

**Old code still works!**

```python
# OLD CODE (still works):
ann = Announcement(
    prefix="1.2.0.0/16",
    timestamp=Timestamps.VICTIM.value,  # Still returns 0
)

# NEW CODE (with realistic timestamps):
ann = Announcement(
    prefix="1.2.0.0/16",
    timestamp=Timestamps.get_victim_timestamp(),  # Returns Unix timestamp
)
```

### 9.3 Usage Guide

**For BGPSentry Integration:**

```bash
# 1. Export announcements with realistic timestamps
python3 export_for_bgpsentry.py

# 2. Load into BGPSentry
# (Your BGPSentry blockchain code)

# 3. Process with PoP consensus
# (Your consensus implementation)

# 4. Write to blockchain with timestamps
# (Your blockchain write code)
```

**For Regular BGPy Research (Unchanged):**

```python
# Regular BGPy simulations work exactly as before
from bgpy.simulation_framework import PrefixHijack, ScenarioConfig

scenario = PrefixHijack(...)
scenario.setup_engine(engine)
engine.run(scenario=scenario)
# No changes needed to existing research code!
```

---

## 10. Conclusion

### What We Accomplished

✅ **Modified BGPy core** to generate realistic Unix timestamps
✅ **Maintained backwards compatibility** with existing code
✅ **Created export tool** for BGPSentry integration
✅ **Documented complete system** for academic presentation

### Key Innovations

1. **Realistic Timestamps:** Announcements now have actual Unix time
2. **Temporal Realism:** Victims announce before attackers (10-30 min delay)
3. **Blockchain-Ready:** Data format compatible with BGPSentry
4. **Minimal Changes:** Only 4 files modified in BGPy core

### BGPSentry Benefits

1. **Audit Trail:** Blockchain records when BGP events occurred
2. **Pattern Detection:** Identify timing patterns of attacks
3. **Historic Rating:** Build AS reputation over time
4. **Rate Handling:** Timestamps enable batching/sampling

### Trace-Driven Dataset Generator (v2)

In addition to the core timestamp modifications described above, a **trace-driven dataset generator** (`generate_rpki_dataset.py`) was developed to produce labeled ML datasets for BGPSentry evaluation. This generator builds on all the BGPy modifications and adds:

1. **Stratified hierarchical sampling** from CAIDA topology (preserves Internet tier ratios)
2. **Real RPKI data** from rov-collector (6 measurement sources) for validator classification
3. **Dynamic per-AS prefix counts** proportional to AS type (stubs: 1-3, transit: 5-20, clique: 20-50)
4. **Multiple attack instances** per type with diverse victim/attacker pairs
5. **Per-hop convergence jitter** modeling BGP MRAI timer (RFC 4271)
6. **Full Adj-RIB-In capture** with multi-hop relay for complete consensus coverage

The design principle: *"Topology from CAIDA, RPKI from rov-collector, prefix counts proportional to real AS sizes, propagation via Gao-Rexford -- only attack injection is simulated, as real BGP feeds lack ground truth labels."*

For full methodology, see [`dataset/DATASET_METHODOLOGY.md`](../dataset/DATASET_METHODOLOGY.md).

### Future Work

- [x] ~~Extend to more scenarios (RouteLeaks, etc.)~~ -- Added bogon injection and route flapping
- [x] ~~Add configurable timestamp ranges~~ -- Per-hop convergence jitter implemented
- [x] ~~Implement RPKI observer simulation~~ -- All nodes participate with real RPKI classification
- [ ] Create full BGPSentry prototype integration
- [ ] Evaluate with larger topologies (10,000+ nodes)
- [ ] Add time-series analysis of trust score evolution

---

## References

1. BGPy Repository: https://github.com/jfuruness/bgpy
2. CAIDA AS Relationships: https://www.caida.org/catalog/datasets/as-relationships/
3. BGP RFC 4271: https://datatracker.ietf.org/doc/html/rfc4271
4. RPKI ROA: https://datatracker.ietf.org/doc/html/rfc6482

---

**Document Version:** 2.0
**Last Updated:** 2026-02-25
**Contact:** BGPSentry Development Team

# Quick Start - Scenario 2: Edge Firewall Analysis

## Mục Đích

Phân tích edge firewall để tìm:
- ⚠️ **Rule thừa** (redundant - không bao giờ match)
- ❌ **Rule chặn nhầm** (problematic - block legitimate traffic)
- 📊 Phân bố verdict (ACCEPT/DROP/etc.)
- 🔍 Đường đi packet qua rules

## Quick Run

### 1. Start Backend

```bash
cd backend
sudo python3 app.py
```

### 2. Run Test

```bash
cd tests/scenarios
sudo python3 scenario_2_edge_firewall.py
```

## Expected Output

```
================================================================================
SCENARIO 2: EDGE FIREWALL WITH NETFILTER MANAGER
================================================================================

[1/7] Setting up network namespaces...
  ✓ Network connectivity verified

[2/7] Configuring nftables in edge namespace...
  ↳ Input chain rules:
    - Rule 1: Enable trace for all packets
    - Rule 2: Allow established/related connections
    - Rule 3: Allow loopback
    - Rule 4: Allow ICMP
    - Rule 5: Allow HTTP (port 80) from client
    - Rule 6: Allow SSH from admin IP (REDUNDANT)
    - Rule 7: Allow HTTPS (port 443) - REDUNDANT
    - Rule 8: Drop all from attacker
    - Rule 9: Drop port 8080 - PROBLEMATIC
    - Rule 10: Rate limit port 9999
    - Rule 11: Allow DNS from 192.168.1.1 - REDUNDANT
    - Rule 12: Accept all other traffic
  ✓ Nftables configuration complete

[3/7] Testing with NFT Tracer Realtime Mode
  ✓ NFT Tracer realtime session started

[4/7] Generating Traffic
--- Phase 1: Legitimate Traffic ---
  ↳ Generating legitimate traffic from client...
    - Sending ICMP pings...
    - Sending HTTP traffic (port 80)...
    - Sending HTTPS traffic (port 443)...
  ✓ Sent ~80 legitimate packets

--- Phase 2: Traffic to Problematic Rule ---
  ↳ Generating traffic to port 8080...
  ✓ Sent 30 packets to port 8080 (blocked by rule 9)

--- Phase 3: Attack Traffic ---
  ↳ Generating attack traffic from attacker...
    - Attack: Scanning multiple ports...
    - Attack: Rate limit test on port 9999...
  ✓ Sent ~160 attack packets

[5/7] Collecting Nftables Counters
  Nftables counters:
    prerouting: {'rule_1': 270}
    input: {'rule_2': 85, 'rule_3': 0, 'rule_4': 20, 'rule_5': 50,
            'rule_6': 0, 'rule_7': 10, 'rule_8': 160, 'rule_9': 30,
            'rule_10': 5, 'rule_11': 0, 'rule_12': 15}

[6/7] Analyzing Results
  ↳ Analyzing 265 realtime events...
  ✓ Analysis complete:
    - Total events: 265
    - Verdict distribution: {'ACCEPT': 78, 'DROP': 187}
    - Unique source IPs: 2

  ↳ Analyzing rules for issues...
    ⚠ Rule 6 is REDUNDANT (0 packets): ip saddr 10.20.0.10 tcp dport 22 accept
    ⚠ Rule 7 is REDUNDANT (0 packets): tcp dport 443 accept
    ⚠ Rule 9 is PROBLEMATIC (blocks port 8080): tcp dport 8080 drop
    ⚠ Rule 11 is REDUNDANT (0 packets): ip saddr 192.168.1.1 udp dport 53 accept

  ✓ Found 3 redundant rules
  ✓ Found 1 problematic rules

================================================================================
TEST RESULTS SUMMARY
================================================================================

Traffic Generated:
  Legitimate traffic: 80 packets
  Problematic traffic (port 8080): 30 packets
  Attack traffic: 160 packets
  Total sent: 270 packets

NFT Tracer Detection:
  Total events detected: 265
  Verdict distribution: {'ACCEPT': 78, 'DROP': 187}

Rule Analysis:
  Total rules: 12
  Redundant rules: 3 - [6, 7, 11]
  Problematic rules: 1 - [9]

================================================================================
RECOMMENDATIONS FOR NETFILTER MANAGER
================================================================================

1. Remove Redundant Rules:
   - Rule 6: SSH from 10.20.0.10 (never matches)
   - Rule 7: HTTPS port 443 (rarely used)
   - Rule 11: DNS from 192.168.1.1 (wrong subnet)

2. Fix Problematic Rules:
   - Rule 9: Currently drops ALL port 8080 traffic
   - Recommendation: Allow port 8080 from trusted sources
   - Suggested fix: "ip saddr 10.20.0.2 tcp dport 8080 accept"

3. Rule Optimization:
   - Move frequently matched rules to top
   - Consider combining similar rules
   - Add explicit DROP at end of chain

[7/7] Saving results...
  ✓ Results saved to results/scenario_2_results.json
  ✓ Realtime events saved to results/scenario_2_realtime_events.json
  ✓ Report generated: results/scenario_2_report.md
```

## View Results

### 1. Summary Report

```bash
cat ../results/scenario_2_report.md
```

### 2. Redundant Rules

```bash
cat ../results/scenario_2_results.json | jq '.results[0].redundant_rules'
# Output: [6, 7, 11]
```

### 3. Problematic Rules

```bash
cat ../results/scenario_2_results.json | jq '.results[0].problematic_rules'
# Output: [9]
```

### 4. Rule Statistics

```bash
cat ../results/scenario_2_results.json | jq '.results[0].rule_stats[] | {rule_id, packets, verdict, is_redundant, is_problematic}'
```

Example output:
```json
{
  "rule_id": 6,
  "packets": 0,
  "verdict": "ACCEPT",
  "is_redundant": true,
  "is_problematic": false
}
{
  "rule_id": 9,
  "packets": 30,
  "verdict": "DROP",
  "is_redundant": false,
  "is_problematic": true
}
```

### 5. Verdict Distribution

```bash
cat ../results/scenario_2_results.json | jq '.results[0].verdict_distribution'
```

### 6. Nftables Trace

```bash
# View all trace
cat ../results/scenario_2_nft_trace.log

# View only drops
grep "verdict drop" ../results/scenario_2_nft_trace.log

# View packets to port 8080
grep "dport 8080" ../results/scenario_2_nft_trace.log
```

## Understanding Results

### Redundant Rules

**What:** Rules that never match any traffic (counter = 0)

**Why it matters:**
- Wastes processing time (minimal but adds up)
- Makes ruleset harder to maintain
- Can indicate misconfiguration

**Example:**
```
Rule 6: ip saddr 10.20.0.10 tcp dport 22 accept
Counter: 0 packets

Reason: No traffic from 10.20.0.10 (admin IP doesn't exist in test)
Action: Remove this rule
```

### Problematic Rules

**What:** Rules that block legitimate traffic

**Why it matters:**
- Breaks legitimate applications
- Users can't access needed services
- May indicate security policy error

**Example:**
```
Rule 9: tcp dport 8080 drop
Counter: 30 packets (all from legitimate client 10.20.0.2)

Reason: Too broad - blocks all 8080 traffic
Action: Replace with source-specific rule:
  "ip saddr 10.20.0.2 tcp dport 8080 accept"
```

### Verdict Distribution

```json
{
  "ACCEPT": 78,    // Legitimate traffic passed
  "DROP": 187,     // Blocked (attacker: 160 + port 8080: 30)
  "CONTINUE": 15,  // Rule continues to next
  "RETURN": 5      // Chain returns
}
```

**Analysis:**
- 29% acceptance rate (78/270)
- 69% drop rate (187/270)
- Most drops are good (attacker blocked)
- 30 drops are problematic (port 8080)

## Quick Fixes

### Fix Rule 9 (Problematic)

**Current rule:**
```bash
sudo ip netns exec edge nft add rule inet edgefilter input tcp dport 8080 drop
```

**Better rule:**
```bash
# Delete old rule
sudo ip netns exec edge nft delete rule inet edgefilter input handle <handle_number>

# Add new rule (allow from trusted IP)
sudo ip netns exec edge nft add rule inet edgefilter input \
  ip saddr 10.20.0.2 tcp dport 8080 counter accept
```

### Remove Redundant Rules

```bash
# Remove rule 6 (SSH from admin)
sudo ip netns exec edge nft delete rule inet edgefilter input handle <handle_6>

# Remove rule 11 (DNS from 192.168.1.1)
sudo ip netns exec edge nft delete rule inet edgefilter input handle <handle_11>
```

**Note:** Get handle numbers with:
```bash
sudo ip netns exec edge nft -a list ruleset
```

## Integration with Netfilter Manager

### Data for UI

The test provides JSON data that can be used by Netfilter Manager UI:

```javascript
// Rule statistics for table display
{
  rule_id: 9,
  chain: "input",
  rule_text: "tcp dport 8080 drop",
  packets: 30,
  verdict: "DROP",
  is_redundant: false,
  is_problematic: true  // Show warning icon in UI
}

// Recommendations
{
  redundant_rules: [6, 7, 11],  // Show "Remove" button
  problematic_rules: [9],        // Show "Fix" button with suggestion
}
```

### UI Mockup

```
┌─────────────────────────────────────────────────────────────┐
│ Netfilter Manager - Edge Firewall Analysis                 │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│ ⚠️ 3 Redundant Rules Found                                  │
│ ❌ 1 Problematic Rule Found                                 │
│                                                             │
│ Rule ID │ Packets │ Verdict │ Status        │ Actions     │
│─────────┼─────────┼─────────┼───────────────┼─────────────│
│ 6       │ 0       │ ACCEPT  │ ⚠️ REDUNDANT   │ [Remove]    │
│ 7       │ 10      │ ACCEPT  │ ℹ️ Low usage   │ [Keep]      │
│ 9       │ 30      │ DROP    │ ❌ PROBLEMATIC │ [Fix] [Edit]│
│ 11      │ 0       │ ACCEPT  │ ⚠️ REDUNDANT   │ [Remove]    │
│                                                             │
│ [Clean Up All Redundant Rules]                             │
└─────────────────────────────────────────────────────────────┘
```

## Troubleshooting

### No redundant rules found

**Possible reasons:**
- All rules are being used (good!)
- Not enough diverse traffic
- Test duration too short

**Solution:**
```bash
# Run test for longer with more traffic types
# Edit scenario_2_edge_firewall.py:
# Increase packet counts in generate_*_traffic()
```

### All rules show as redundant

**Problem:** Even legitimate rules show 0 packets

**Solution:**
```bash
# Check namespace connectivity
sudo ip netns exec client ping 10.20.0.1

# Check nftables is running
sudo ip netns exec edge nft list ruleset

# Verify counters are enabled
sudo ip netns exec edge nft list ruleset | grep counter
```

### Backend connection fails

**Problem:** Can't connect to NFT Tracer

**Solution:**
```bash
# Verify backend is running
curl http://localhost:5000/api/health

# Check if port 5000 is open
sudo netstat -tlnp | grep 5000

# Start backend if needed
cd backend && sudo python3 app.py
```

## Next Steps

1. **Apply Fixes**
   - Remove redundant rules
   - Fix problematic rule 9
   - Test traffic still works

2. **Monitor Continuously**
   - Run test weekly
   - Track rule usage over time
   - Alert on new redundant rules

3. **Extend Analysis**
   - Add more traffic types
   - Test with real applications
   - Analyze performance impact

## Documentation

- Full guide: `SCENARIO_2_README.md`
- Scenario 1: `SCENARIO_1_README.md`

## Support

Issues: https://github.com/SeanNG21/nft-tracer-app/issues

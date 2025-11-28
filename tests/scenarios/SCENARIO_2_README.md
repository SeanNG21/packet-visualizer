# Scenario 2: Edge Firewall với Netfilter Manager

## Tổng Quan

Kịch bản này mô phỏng một edge firewall/server biên với nhiều nftables rules phức tạp để:
- Phát hiện **rule thừa** (redundant rules - không bao giờ match)
- Phát hiện **rule chặn nhầm** (problematic rules - block legitimate traffic)
- Phân tích phân bố packet theo layer (NIC, Netfilter, Application)
- Theo dõi verdict distribution (ACCEPT, DROP, REJECT, QUEUE, etc.)
- Truy vết đường đi packet qua tables/chains/rules
- Đưa ra recommendations cho Netfilter Manager UI

## Kiến Trúc Hệ Thống

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Linux Host Machine                          │
│                                                                       │
│  ┌─────────────┐         ┌──────────────┐         ┌──────────────┐ │
│  │ Namespace:  │         │  Namespace:  │         │  Namespace:  │ │
│  │  client     │◄────────┤    edge      ├─────────►  attacker    │ │
│  │             │  veth   │ (Firewall)   │  veth   │             │ │
│  │ 10.20.0.2   │         │  10.20.0.1   │         │ 10.20.0.3   │ │
│  │             │         │              │         │             │ │
│  │ Legitimate  │         │  12 Rules:   │         │  Attack     │ │
│  │ Traffic:    │         │  - 3 Good    │         │  Traffic:   │ │
│  │ - HTTP:80   │         │  - 3 Redundant│        │  - Port     │ │
│  │ - HTTPS:443 │         │  - 1 Problem │         │    Scan     │ │
│  │ - Port:8080 │         │  - 5 Normal  │         │  - Flood    │ │
│  └─────────────┘         └──────────────┘         └──────────────┘ │
│                                  ▲                                   │
│                                  │ eBPF + WebSocket                 │
│                                  ▼                                   │
│                          ┌──────────────┐                           │
│                          │ NFT Tracer   │                           │
│                          │ Backend      │                           │
│                          │ (Port 5000)  │                           │
│                          └──────────────┘                           │
└─────────────────────────────────────────────────────────────────────┘
```

## Cấu Hình Chi Tiết

### Network Namespaces

**Edge Namespace (edge):**
- Interface: `veth-edge`, `veth-edge-att`
- IP: `10.20.0.1/24`, `10.20.0.254/24`
- Role: Edge firewall với nhiều rules

**Client Namespace (client):**
- Interface: `veth-client`
- IP: `10.20.0.2/24`
- Role: Legitimate client

**Attacker Namespace (attacker):**
- Interface: `veth-att`
- IP: `10.20.0.3/24`
- Role: Simulated attacker

### Nftables Rules (trong edge)

```nft
table inet edgefilter {
  chain prerouting {
    type filter hook prerouting priority 0;

    # Rule 1: Enable trace for all packets
    meta nftrace set 1 counter
  }

  chain input {
    type filter hook input priority 0; policy accept;

    # Rule 2: Allow established/related (HIGH TRAFFIC)
    ct state established,related counter accept

    # Rule 3: Allow loopback
    iif lo counter accept

    # Rule 4: Allow ICMP
    ip protocol icmp counter accept

    # Rule 5: Allow HTTP from client (LEGITIMATE)
    ip saddr 10.20.0.2 tcp dport 80 counter accept

    # Rule 6: Allow SSH from admin IP (REDUNDANT - never matches)
    ip saddr 10.20.0.10 tcp dport 22 counter accept

    # Rule 7: Allow HTTPS (REDUNDANT - rarely used)
    tcp dport 443 counter accept

    # Rule 8: Drop all from attacker (SECURITY)
    ip saddr 10.20.0.3 counter drop

    # Rule 9: Drop port 8080 (PROBLEMATIC - blocks legitimate)
    tcp dport 8080 counter drop

    # Rule 10: Rate limit port 9999
    tcp dport 9999 limit rate over 10/second counter drop

    # Rule 11: Allow DNS from specific IP (REDUNDANT)
    ip saddr 192.168.1.1 udp dport 53 counter accept

    # Rule 12: Accept all other (DEFAULT)
    counter accept
  }

  chain forward {
    type filter hook forward priority 0;
  }
}
```

## Kịch Bản Test

### Phase 1: Legitimate Traffic

**From Client (10.20.0.2):**

1. **ICMP Ping** → Should ACCEPT (Rule 4)
   ```bash
   ping -c 20 10.20.0.1
   ```

2. **HTTP Traffic** → Should ACCEPT (Rule 5)
   ```bash
   hping3 -c 50 -S -p 80 10.20.0.1
   ```

3. **HTTPS Traffic** → Should ACCEPT (Rule 7)
   ```bash
   hping3 -c 10 -S -p 443 10.20.0.1
   ```

**Expected:**
- ~80 packets accepted
- Rules 2, 3, 4, 5, 7 counters increase
- Rules 6, 11 counters stay 0 (redundant)

### Phase 2: Problematic Traffic

**From Client (10.20.0.2):**

**Port 8080 Traffic** → Will be DROPPED by Rule 9 (PROBLEMATIC)
```bash
hping3 -c 30 -S -p 8080 10.20.0.1
```

**Expected:**
- 30 packets dropped
- Rule 9 counter increases
- **Issue:** Legitimate client blocked by overly broad rule

### Phase 3: Attack Traffic

**From Attacker (10.20.0.3):**

1. **Port Scan** → Should DROP (Rule 8)
   ```bash
   # Scan ports: 22, 80, 443, 3306, 5432, 8080
   for port in 22 80 443 3306 5432 8080; do
     hping3 -c 10 -S -p $port 10.20.0.1
   done
   ```

2. **Rate Limit Test** → DROP after threshold (Rule 10)
   ```bash
   hping3 -c 100 -i u1000 -S -p 9999 10.20.0.1
   ```

**Expected:**
- All traffic from 10.20.0.3 dropped by Rule 8
- Rule 8 counter ~160
- Rule 10 may trigger for rate limiting

## Analysis & Detection

### 1. Redundant Rules Detection

**Criteria:** Counter = 0 after significant traffic

**Detected Redundant Rules:**
- **Rule 6:** SSH from 10.20.0.10 (admin IP never sends traffic)
- **Rule 7:** HTTPS port 443 (if no HTTPS traffic sent)
- **Rule 11:** DNS from 192.168.1.1 (wrong subnet, never matches)

**Recommendation:** Remove these rules to simplify ruleset

### 2. Problematic Rules Detection

**Criteria:** Blocks legitimate traffic patterns

**Detected Problematic Rules:**
- **Rule 9:** Drops ALL port 8080 traffic
  - **Issue:** Client may need port 8080 for legitimate applications
  - **Impact:** 30 packets from legitimate client blocked
  - **Fix:** Replace with: `ip saddr 10.20.0.2 tcp dport 8080 accept`

### 3. Layer Distribution

**Expected packet flow:**

```
NIC Layer → TC Ingress → Prerouting Hook → Routing → Input Hook → Application
```

**Tracking:**
- NIC: All incoming packets
- Prerouting: All packets (Rule 1 sets trace)
- Input: Packets destined to edge
- Netfilter: Verdict decisions (ACCEPT/DROP)

### 4. Verdict Distribution

**Expected:**
```json
{
  "ACCEPT": ~80,  // Legitimate traffic
  "DROP": ~190,   // Attacker (160) + Port 8080 (30)
  "CONTINUE": ~X, // Intermediate verdicts
  "RETURN": ~Y    // Chain returns
}
```

## Metrics Thu Thập

### NFT Tracer (via WebSocket)

1. **Per-rule metrics:**
   - Rule ID
   - Packets matched
   - Verdict type
   - Hit rate (packets/second)

2. **Layer metrics:**
   - Packets per layer (NIC, Netfilter, etc.)
   - Drops per layer

3. **Verdict metrics:**
   - Total ACCEPT
   - Total DROP
   - Other verdicts

### Nftables Counters

```bash
# In edge namespace
sudo ip netns exec edge nft list ruleset
```

**Expected counters:**
```
Rule 1 (trace): ~270 packets
Rule 2 (established): ~X packets (depends on handshakes)
Rule 3 (loopback): ~0
Rule 4 (ICMP): ~20
Rule 5 (HTTP): ~50
Rule 6 (SSH admin): 0 ⚠️ REDUNDANT
Rule 7 (HTTPS): ~10
Rule 8 (drop attacker): ~160
Rule 9 (drop 8080): ~30 ⚠️ PROBLEMATIC
Rule 10 (rate limit): ~0-90 (depends on rate)
Rule 11 (DNS): 0 ⚠️ REDUNDANT
Rule 12 (default accept): ~X
```

### nft monitor trace

```bash
sudo ip netns exec edge nft monitor trace > scenario_2_nft_trace.log
```

**Captures:**
- Packet enters prerouting hook
- Packet enters input hook
- Rule matching sequence
- Final verdict per packet
- Full packet headers

## Output Files

Test tạo ra các file sau trong `tests/results/`:

1. **scenario_2_results.json**
   - Rule statistics with counters
   - List of redundant rules
   - List of problematic rules
   - Verdict distribution
   - Performance metrics

2. **scenario_2_realtime_events.json**
   - Raw realtime events từ WebSocket
   - Per-packet details với layer, verdict, timestamp

3. **scenario_2_report.md**
   - Executive summary
   - Rule analysis table
   - Recommendations for each issue
   - Netfilter Manager actions

4. **scenario_2_nft_trace.log**
   - Detailed netfilter trace output
   - Rule-by-rule packet path

## Cách Sử Dụng

### Prerequisites

1. **Start NFT Tracer backend:**
```bash
cd backend
sudo python3 app.py
```

2. **Install dependencies:**
```bash
sudo apt-get install -y hping3 nftables iproute2
pip3 install requests python-socketio
```

### Run Test

```bash
cd tests/scenarios
sudo python3 scenario_2_edge_firewall.py
```

### View Results

```bash
# Human-readable report
cat ../results/scenario_2_report.md

# JSON results
cat ../results/scenario_2_results.json | jq

# Redundant rules
cat ../results/scenario_2_results.json | jq '.results[0].redundant_rules'

# Problematic rules
cat ../results/scenario_2_results.json | jq '.results[0].problematic_rules'

# Rule statistics
cat ../results/scenario_2_results.json | jq '.results[0].rule_stats'

# nft trace log
grep "verdict drop" ../results/scenario_2_nft_trace.log
```

## Phân Tích Kết Quả

### Example Output

```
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
  Redundant rules: 3 - [6, 11]
  Problematic rules: 1 - [9]

Redundant Rules Details:
  Rule 6: ip saddr 10.20.0.10 tcp dport 22 accept
    Counter: 0 packets (NEVER MATCHED)

  Rule 11: ip saddr 192.168.1.1 udp dport 53 accept
    Counter: 0 packets (NEVER MATCHED)

Problematic Rules Details:
  Rule 9: tcp dport 8080 drop
    Counter: 30 packets
    Issue: Blocks legitimate traffic to port 8080

================================================================================
RECOMMENDATIONS FOR NETFILTER MANAGER
================================================================================

1. Remove Redundant Rules:
   - Rule 6: SSH from 10.20.0.10 (never matches)
   - Rule 11: DNS from 192.168.1.1 (never matches)

2. Fix Problematic Rules:
   - Rule 9: Currently drops ALL port 8080 traffic
   - Recommendation: Allow port 8080 from trusted sources
   - Suggested fix: "ip saddr 10.20.0.2 tcp dport 8080 accept"

3. Rule Optimization:
   - Move frequently matched rules to top
   - Consider combining similar rules
   - Add explicit DROP at end of chain

4. Security Improvements:
   - Rule 8 correctly blocks attacker IP
   - Consider adding rate limiting to more services
```

## Netfilter Manager Integration

### UI Features to Implement

1. **Rule Statistics Dashboard**
   ```
   Rule ID | Packets | Status      | Action
   --------|---------|-------------|--------
   6       | 0       | ⚠️ REDUNDANT | Remove
   9       | 30      | ❌ PROBLEM  | Edit
   11      | 0       | ⚠️ REDUNDANT | Remove
   ```

2. **Visual Packet Flow**
   ```
   Client (10.20.0.2)
     ├── HTTP :80 ──→ [Rule 5] ──→ ✅ ACCEPT (50 pkts)
     ├── Port :8080 ──→ [Rule 9] ──→ ❌ DROP (30 pkts) ⚠️
     └── HTTPS :443 ──→ [Rule 7] ──→ ✅ ACCEPT (10 pkts)

   Attacker (10.20.0.3)
     └── All traffic ──→ [Rule 8] ──→ ❌ DROP (160 pkts) ✅
   ```

3. **Rule Editor with Recommendations**
   ```
   Rule 9: tcp dport 8080 drop

   ⚠️ Warning: This rule blocked 30 legitimate packets

   Suggested fix:
   ┌─────────────────────────────────────────────┐
   │ ip saddr 10.20.0.2 tcp dport 8080 accept  │
   │                                             │
   │ [Apply Fix]  [Disable Rule]  [Cancel]     │
   └─────────────────────────────────────────────┘
   ```

4. **Cleanup Wizard**
   ```
   Found 2 redundant rules:

   ☐ Rule 6: SSH from admin IP (0 packets in 7 days)
   ☐ Rule 11: DNS from 192.168.1.1 (0 packets in 7 days)

   [Remove Selected Rules]
   ```

## Advanced Analysis

### Packet Path Tracing

Với `nft monitor trace`, ta thấy:

```
trace id 3c7a2b packet: iif "veth-edge" ether saddr ... ip saddr 10.20.0.2 ip daddr 10.20.0.1 tcp sport 12345 dport 8080
trace id 3c7a2b rule meta nftrace set 1 counter packets 1 (prerouting)
trace id 3c7a2b rule tcp dport 8080 counter packets 1 drop (input)
trace id 3c7a2b verdict drop
```

**Analysis:**
- Packet from legitimate client (10.20.0.2)
- Destination port 8080
- Matched Rule 9 → DROP
- **Conclusion:** Legitimate traffic blocked

### Counter-based Optimization

**Original rule order:**
```
Rule 2: established/related    (high traffic)
Rule 3: loopback               (low traffic)
Rule 4: ICMP                   (medium traffic)
...
```

**Optimized order (by packet count):**
```
Rule 2: established/related    (highest - keep at top)
Rule 5: HTTP from client       (high)
Rule 4: ICMP                   (medium)
Rule 3: loopback               (low - move down)
```

### Security Analysis

**Good Rules:**
- Rule 8: Blocks attacker effectively (160 drops)
- Rule 10: Rate limiting works

**Issues:**
- No explicit default DROP (relies on policy accept)
- Rule 9 too broad (should be source-specific)
- Missing rules for common attacks (SYN flood, etc.)

## Comparison: Tools

| Feature | NFT Tracer | nft monitor | nft list ruleset |
|---------|-----------|-------------|------------------|
| Rule counters | ✅ Auto | ❌ Manual | ✅ Display |
| Redundant detection | ✅ Auto | ❌ No | ⚠️ Manual |
| Problematic detection | ✅ Auto | ⚠️ Manual | ❌ No |
| Realtime events | ✅ WebSocket | ⚠️ stdout | ❌ No |
| Recommendations | ✅ Auto | ❌ No | ❌ No |
| UI Integration | ✅ REST API | ❌ No | ❌ No |

## Troubleshooting

### Rule counters not updating

**Problem:** Counters stay at 0 even with traffic

**Solution:**
```bash
# Check traffic is reaching edge namespace
sudo ip netns exec edge tcpdump -i veth-edge -n

# Verify rules have counter keyword
sudo ip netns exec edge nft list ruleset | grep counter
```

### Can't connect namespaces

**Problem:** Ping fails between namespaces

**Solution:**
```bash
# Check routes
sudo ip netns exec client ip route

# Check interfaces are up
sudo ip netns exec edge ip link show
```

### nft monitor trace shows nothing

**Problem:** No trace output

**Solution:**
```bash
# Ensure meta nftrace set 1 is in prerouting
sudo ip netns exec edge nft list chain inet edgefilter prerouting

# Check monitor is running in correct namespace
sudo ip netns exec edge nft monitor trace
```

## Next Steps

1. **Implement fixes:**
   - Remove redundant rules 6, 11
   - Fix rule 9 to allow port 8080 from trusted IPs

2. **Automate monitoring:**
   - Schedule periodic analysis
   - Alert on new redundant rules
   - Alert on blocked legitimate traffic

3. **Netfilter Manager UI:**
   - Implement rule editor with recommendations
   - Visual packet flow diagram
   - One-click cleanup for redundant rules

4. **Extend analysis:**
   - Add more complex scenarios
   - Test with real applications
   - Performance impact analysis

## References

- [nftables wiki](https://wiki.nftables.org/)
- [eBPF documentation](https://ebpf.io/)
- [Netfilter documentation](https://www.netfilter.org/documentation/)
- [NFT Tracer documentation](../../README.md)

## License

Same as NFT Tracer main project

## Authors

NFT Tracer Development Team

**Last Updated:** 2025-11-28

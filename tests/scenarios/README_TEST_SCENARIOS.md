# Test Scenarios - Network Namespace vs Loopback

## Vấn Đề Với Loopback Tracing

### Tại sao KHÔNG nên trace loopback (127.0.0.1)?

1. **Optimized Path trong Kernel**:
   - Loopback traffic có path ngắn hơn (kernel optimization)
   - Bỏ qua nhiều layers: GRO, TC, driver RX/TX
   - Không representative cho real-world traffic

2. **Missing Events**:
   - Ít function calls hơn
   - Không thấy đầy đủ pipeline
   - Khó test toàn bộ layers

3. **Unrealistic Testing**:
   - Production traffic KHÔNG phải loopback
   - Test cần giống production environment
   - Loopback không test được NIC, driver, TC

## Giải Pháp: Network Namespace

### Lợi ích của Network Namespace

1. **Realistic Traffic Path**:
   ```
   App → Socket → IP → Netfilter → Routing → TC → Driver → veth
       → veth → Driver → TC → Netfilter → Routing → IP → Socket → App
   ```
   - Đầy đủ các layers
   - Giống real network traffic
   - Test được TC, NAT, Conntrack

2. **Isolation**:
   - Tách biệt attacker và victim
   - Không ảnh hưởng host network
   - Có thể chạy parallel tests

3. **Flexibility**:
   - Cấu hình nftables rules
   - Control network topology
   - Simulate different scenarios

## Cấu Trúc Test Scenarios

### scenario_1_drop_detection.py

**Mục đích**: Test nftables whitelist và drop detection

**Môi trường**:
```
┌──────────────────┐         ┌──────────────────┐
│  attns namespace │         │  dbns namespace  │
│  10.10.0.2/24    │◄───────►│  10.10.0.1/24    │
│  (Client/Attack) │ veth    │  (DB Server)     │
└──────────────────┘         └──────────────────┘

Nftables rules in dbns:
- ACCEPT: 10.10.0.2 → 10.10.0.1:5432
- DROP: * → 10.10.0.1:5432 (với nftrace)
```

**Test Flow**:
1. Phase 1: Baseline traffic (whitelist IP, normal rate)
2. Phase 2: Legitimate spike (whitelist IP, high rate)
3. Phase 3: Attack spike (random IPs)

**Kỳ vọng**:
- Phase 1 & 2: ACCEPT (từ whitelist IP)
- Phase 3: DROP (từ non-whitelist IPs)

**Đã update cho app hiện tại**:
- ✅ API endpoints đúng
- ✅ Field names matching SessionStatsTracker
- ✅ Sử dụng nftables counters làm fallback
- ✅ WebSocket events cho detailed metrics

### scenario_attack_simulation_v2.py (MỚI)

**Mục đích**: Mô phỏng các loại tấn công để test detection ở từng layer

**Môi trường**:
```
┌────────────────────┐         ┌─────────────────────┐
│  attns namespace   │         │ victimns namespace  │
│  10.10.10.2/24     │◄───────►│  10.10.10.1/24      │
│  (Attacker)        │ veth    │  (Victim/Target)    │
└────────────────────┘         └─────────────────────┘

NFT Tracer runs INSIDE victimns to capture traffic
```

**Các Phase Tấn Công**:

1. **Phase A: Port Scan**
   - Target: Transport layer (TCP/UDP)
   - Tool: hping3
   - Expected: TCP RESET, UDP ICMP Port Unreachable
   - Events: EVENT_TYPE_TCP_DROP, EVENT_TYPE_UDP_DROP

2. **Phase B: SYN Flood**
   - Target: TC, Conntrack, Transport
   - Tool: hping3 (flood mode)
   - Expected: High rate TCP SYN
   - Events: TC_IN, CT_IN, TCP_IN, possibly drops

3. **Phase C: UDP Flood**
   - Target: Socket layer (queue overflow)
   - Tool: hping3 (UDP, large payload)
   - Expected: Socket queue full
   - Events: SOCK_DROP

4. **Phase D: IP Spoofing**
   - Target: NAT, Conntrack, Routing
   - Tool: hping3 -a (spoof source IP)
   - Expected: NAT/Conntrack confusion, routing errors

5. **Phase E: Application Overload**
   - Target: Socket layer, Application
   - Tool: curl (HTTP flood)
   - Expected: Socket buffer full, app slow

**Thay đổi so với version cũ**:
- ❌ Cũ: Sử dụng loopback (127.0.0.1)
- ✅ Mới: Sử dụng network namespace (giống scenario_1)
- ✅ Mới: Traffic path đầy đủ hơn
- ✅ Mới: Realistic testing environment

## Cách Chạy Tests

### Prerequisites

```bash
# Install required tools
sudo apt-get install -y hping3 nmap curl

# Install Python dependencies
pip3 install requests psutil python-socketio[client]

# Start NFT Tracer backend
cd backend
sudo python3 app.py
```

### Chạy scenario_1_drop_detection.py

```bash
cd tests/scenarios
sudo python3 scenario_1_drop_detection.py
```

**Kết quả**:
- HTML report với charts
- CSV files (metrics, statistics)
- JSON (detailed data, realtime events)
- Markdown summary

### Chạy scenario_attack_simulation_v2.py

```bash
cd tests/scenarios
sudo python3 scenario_attack_simulation_v2.py
```

**Kết quả**:
- JSON results per phase
- Layer-by-layer detection metrics
- Verdict breakdown

## Vấn Đề với eBPF và Network Namespace

### Quan trọng: eBPF Isolation

**Vấn đề**:
```
eBPF hooks trong host namespace KHÔNG thấy traffic trong network namespace!
```

**Giải pháp**:

#### Option 1: Chạy NFT Tracer trong namespace (Khuyến nghị cho testing)
```bash
# Start backend INSIDE victim namespace
sudo ip netns exec victimns python3 backend/app.py

# Hoặc với port forwarding
sudo ip netns exec victimns python3 backend/app.py --port 5000
```

#### Option 2: Sử dụng tc/XDP trong namespace
```bash
# Attach tc filter inside namespace
sudo ip netns exec victimns tc qdisc add dev veth-victim clsact
sudo ip netns exec victimns tc filter add dev veth-victim egress bpf obj my_filter.o sec classifier
```

#### Option 3: Fallback to nftables counters
- Nếu eBPF không thấy traffic
- Sử dụng nftables counters (100% accurate)
- Nftables rules chạy trong namespace → thấy traffic
- Tests hiện tại đã có fallback này

## Expected Behavior

### Scenario 1

**Realtime Stats** (nếu eBPF trong namespace):
```json
{
  "total_packets": 650,
  "total_verdicts": {
    "ACCEPT": 150,  // Phase 1 + 2 (whitelist)
    "DROP": 500     // Phase 3 (random IPs)
  },
  "nodes": {
    "IP Receive": {"count": 650},
    "Netfilter PREROUTING": {"count": 650},
    "Netfilter INPUT": {"count": 650},
    ...
  }
}
```

**Nftables Counters** (fallback):
```bash
# ACCEPT rule counter: 150 packets (whitelist)
# DROP rule counter: 450-500 packets (non-whitelist)
```

### Scenario Attack Simulation v2

**Phase A (Port Scan)**:
```json
{
  "tcp_in": 50,
  "tcp_drop": 50,    // TCP RESET
  "udp_in": 50,
  "udp_drop": 50,    // ICMP Port Unreachable
  "verdict_drop": 100
}
```

**Phase B (SYN Flood)**:
```json
{
  "tc_events": 1000,
  "conntrack_events": 1000,
  "tcp_in": 1000,
  "tcp_drop": 0-50,  // Tùy hệ thống
  "verdict_accept": 950-1000
}
```

## Troubleshooting

### eBPF không thấy traffic

**Triệu chứng**:
- `total_packets = 0`
- `nodes = {}`
- Nhưng nftables counters > 0

**Nguyên nhân**: eBPF chạy trong host namespace, không thấy namespace traffic

**Giải pháp**:
1. Chạy backend trong namespace (xem Option 1 trên)
2. Hoặc accept nftables counters làm source of truth
3. Tests đã handle case này (xem `analyze_realtime_events()`)

### Traffic không đến victim

**Triệu chứng**:
- Ping thất bại
- Nftables counters = 0

**Nguyên nhân**:
- Routing issue
- Interface chưa up
- Firewall host blocking

**Giải pháp**:
```bash
# Check interfaces
sudo ip netns exec victimns ip addr
sudo ip netns exec attns ip addr

# Check routing
sudo ip netns exec victimns ip route
sudo ip netns exec attns ip route

# Test ping
sudo ip netns exec attns ping -c 2 10.10.10.1
```

### hping3 packet loss

**Triệu chứng**:
- hping3 reports 1000 sent
- nftables counts only 800

**Nguyên nhân**:
- Kernel buffer overflow
- High-speed transmission
- veth interface limits

**Expected**: 80-95% delivery rate (NORMAL)

## Comparison Table

| Aspect | Loopback (Old) | Network Namespace (New) |
|--------|----------------|-------------------------|
| Realism | ❌ Low | ✅ High |
| Full Pipeline | ❌ Missing layers | ✅ Complete |
| GRO/TC Testing | ❌ Skipped | ✅ Tested |
| Isolation | ❌ No | ✅ Yes |
| Production-like | ❌ No | ✅ Yes |
| Setup Complexity | ✅ Simple | ⚠️ Medium |
| eBPF Visibility | ⚠️ Limited | ⚠️ Need ns-aware |

## Best Practices

1. **Always use network namespace for testing**
   - Loopback chỉ dùng cho quick debugging
   - Production tests phải dùng namespace

2. **Run backend in victim namespace**
   - Hoặc accept nftables counters
   - Tests đã có fallback

3. **Use realistic traffic patterns**
   - Không flood quá nhanh (kernel buffer overflow)
   - Rate limiting: ~1000 pkt/s max

4. **Check nftables counters**
   - Luôn so sánh với eBPF stats
   - Nftables counters = ground truth

5. **Monitor resource usage**
   - CPU, memory
   - Namespace overhead negligible

## Files Updated

- ✅ `scenario_1_drop_detection.py` - Đã compatible với app hiện tại
- ✅ `scenario_attack_simulation_v2.py` - NEW: Network namespace version
- ❌ `scenario_attack_simulation.py` - OLD: Deprecated (loopback)

## References

- Scenario 1 report: `tests/results/scenario_1_report.html`
- Attack simulation results: `tests/results/attack_simulation_results.json`
- NFT Tracer API: `http://localhost:5000/api`
- Documentation: `backend/REFACTOR_SUMMARY.md`

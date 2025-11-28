# Scenario 1: DB Server Monitoring với Nftables Whitelist

## Tổng Quan

Kịch bản này mô phỏng việc giám sát một DB server sử dụng nftables whitelist để:
- Chỉ cho phép IP được whitelist (10.10.0.2) truy cập DB port 5432
- Phát hiện và ghi nhận các IP "lạ" không thuộc whitelist
- Đo lường spike số lượng request/packet đến DB port
- So sánh hiệu suất giữa NFT Tracer và nftables native trace

## Kiến Trúc Hệ Thống

```
┌─────────────────────────────────────────────────────────────────┐
│                       Linux Host Machine                         │
│                                                                   │
│  ┌─────────────────┐                  ┌─────────────────┐       │
│  │  Namespace:     │                  │  Namespace:     │       │
│  │  dbns           │                  │  attns          │       │
│  │  (DB Server)    │◄─────veth────────►  (Client/      │       │
│  │                 │     pair          │   Attacker)    │       │
│  │  IP: 10.10.0.1  │                  │  IP: 10.10.0.2  │       │
│  │  Port: 5432     │                  │                 │       │
│  │                 │                  │                 │       │
│  │  Nftables:      │                  │  Traffic Gen:   │       │
│  │  - Whitelist    │                  │  - hping3       │       │
│  │  - DROP others  │                  │  - --rand-src   │       │
│  │  - Counters     │                  │                 │       │
│  └─────────────────┘                  └─────────────────┘       │
│          ▲                                                       │
│          │ eBPF + WebSocket                                     │
│          ▼                                                       │
│  ┌──────────────────┐                                           │
│  │  NFT Tracer      │                                           │
│  │  Backend         │                                           │
│  │  (Port 5000)     │                                           │
│  └──────────────────┘                                           │
└─────────────────────────────────────────────────────────────────┘
```

## Cấu Hình Chi Tiết

### Network Namespaces

**DB Namespace (dbns):**
- Interface: `veth-db`
- IP: `10.10.0.1/24`
- Role: DB server được bảo vệ

**Attacker Namespace (attns):**
- Interface: `veth-att`
- IP: `10.10.0.2/24`
- Role: Client hợp lệ + nguồn tấn công

### Nftables Rules (trong dbns)

```nft
table inet dbfilter {
  chain input {
    type filter hook input priority 0; policy accept;

    # Rule 1: Cho phép whitelist IP
    ip saddr 10.10.0.2 tcp dport 5432 counter accept

    # Rule 2: Drop tất cả IP khác
    tcp dport 5432 meta nftrace set 1 counter drop

    # Rule 3: Cho phép established connections
    ct state established,related counter accept
  }
}
```

### Sysctl Configuration

Để cho phép IP spoofing (hping3 --rand-source):

```bash
# Trong cả dbns và attns
net.ipv4.conf.all.rp_filter=0
net.ipv4.conf.veth-*.rp_filter=0
```

## Kịch Bản Test

### Phase 1: Legitimate Traffic (Whitelist)

**Mục đích:** Test rule ACCEPT hoạt động đúng

**Tool:** hping3 từ attns (IP 10.10.0.2)
```bash
hping3 -c 100 -i u10000 -S -p 5432 10.10.0.1
```

**Expected:**
- 100 packets ACCEPT
- Nftables counter accept += 100
- NFT Tracer ghi nhận 100 ACCEPT verdicts

### Phase 2: Attack Traffic (Random Source IPs)

**Mục đích:** Test rule DROP và khả năng phát hiện distributed attack

**Tool:** hping3 với --rand-source
```bash
hping3 -c 500 -i u5000 --rand-source -S -p 5432 10.10.0.1
```

**Expected:**
- ~500 packets DROP (có thể có variation do rate limiting)
- Mỗi packet có source IP khác nhau (random)
- Nftables counter drop += ~500
- NFT Tracer ghi nhận ~500 DROP verdicts từ ~500 unique IPs
- nft monitor trace ghi log chi tiết

## Metrics Thu Thập

### NFT Tracer (via WebSocket)

1. **Packet-level metrics:**
   - Total packets detected
   - Verdict breakdown (ACCEPT, DROP, etc.)
   - Unique source IPs
   - Timestamps

2. **Performance metrics:**
   - CPU usage (%)
   - Execution time (seconds)
   - Events per second

### Nftables Counters

```bash
# Trong dbns
nft list chain inet dbfilter input
```

Output counters:
- ACCEPT counter (packets bytes)
- DROP counter (packets bytes)

### nft monitor trace

```bash
# Trong dbns
nft monitor trace > nft_monitor_trace.log
```

Ghi nhận:
- Detailed trace cho mỗi packet bị DROP
- Rule matching information
- Full packet headers

## Output Files

Test tạo ra các file sau trong `tests/results/`:

1. **scenario_1_results.json**
   - Structured test results
   - Configuration details
   - Metrics comparison

2. **scenario_1_realtime_events.json**
   - Raw realtime events từ WebSocket
   - Chi tiết từng packet (src_ip, dst_ip, verdict, timestamp, etc.)

3. **scenario_1_report.md**
   - Human-readable report
   - Key findings
   - Recommendations

4. **nft_monitor_trace.log**
   - Output từ nft monitor trace
   - Chi tiết netfilter trace

## Cách Sử Dụng

### Prerequisites

1. **Start NFT Tracer backend:**
```bash
cd backend
sudo python3 app.py
```

2. **Install dependencies:**
```bash
# Ubuntu/Debian
sudo apt-get install -y hping3 nftables iproute2

# Python packages
pip3 install requests python-socketio
```

### Run Test

```bash
cd tests/scenarios
sudo python3 scenario_1_drop_detection.py
```

### View Results

```bash
# JSON results
cat ../results/scenario_1_results.json | jq

# Markdown report
cat ../results/scenario_1_report.md

# Realtime events
cat ../results/scenario_1_realtime_events.json | jq '.[] | select(.verdict == "DROP")'

# nft trace log
grep "verdict drop" ../results/nft_monitor_trace.log
```

## Phân Tích Kết Quả

### 1. Detection Accuracy

So sánh:
- Packets sent (hping3 output)
- NFT Tracer detected (WebSocket events)
- Nftables counters (nft list chain)

**Expected accuracy:** >95%

### 2. Unique IP Detection

Với --rand-source, mỗi packet có IP nguồn khác nhau:
- Expected: ~500 unique IPs cho 500 packets
- NFT Tracer should track all unique IPs

### 3. Verdict Breakdown

```json
{
  "ACCEPT": 100,
  "DROP": 500,
  "CONTINUE": X,
  "RETURN": Y
}
```

### 4. Performance

- **CPU Usage:** Should be <10%
- **Execution Time:** ~30-40 seconds
- **Overhead:** Minimal với eBPF

## Lý Do Discrepancy

Có thể có sự khác biệt nhỏ giữa:
- hping3 transmitted count
- NFT Tracer detected count
- Nftables counter

**Nguyên nhân:**

1. **hping3 buffering:**
   - hping3 có thể báo cáo packets đã buffer nhưng chưa gửi

2. **Layer 2 drops:**
   - Một số packets có thể bị drop ở Layer 2 (trước khi đến nftables)

3. **eBPF event loss:**
   - Perf ring buffer có thể mất events dưới high load
   - Cấu hình ring buffer size ảnh hưởng

4. **Rate limiting:**
   - Kernel có thể rate limit tại network driver level
   - Socket buffer overflow

5. **rp_filter (nếu chưa disable):**
   - Reverse path filtering có thể drop spoofed packets sớm

## Comparison: NFT Tracer vs nft monitor trace

| Metric | NFT Tracer | nft monitor trace |
|--------|-----------|-------------------|
| Output format | JSON (structured) | Text (unstructured) |
| CPU overhead | Low (eBPF) | Higher (netlink) |
| Realtime delivery | WebSocket | stdout/file |
| Packet-level detail | Full (Layer 2-7) | Nftables only |
| Unique IP tracking | Automatic | Manual parsing |
| Verdict stats | Automatic | Manual counting |
| Query/Filter | REST API | grep/awk |

## eBPF Hook Points

Scenario này sử dụng các hook points:

1. **nf_hook_slow:**
   - Track packets entering netfilter
   - Capture hook point (PREROUTING, INPUT, etc.)

2. **nft_do_chain:**
   - Track nftables chain evaluation
   - Capture verdict decisions

3. **nft_immediate_eval:**
   - Track immediate actions (accept/drop)

4. **ip_rcv / ip_local_deliver:**
   - Track packet path in IP stack

## Troubleshooting

### 1. Backend not available

```
Error: Cannot connect to NFT Tracer backend
```

**Solution:**
```bash
cd backend
sudo python3 app.py
```

### 2. Permission denied

```
Error: [Errno 1] Operation not permitted
```

**Solution:**
```bash
sudo python3 scenario_1_drop_detection.py
```

### 3. Namespace already exists

```
Error: Cannot create netns: File exists
```

**Solution:**
Script tự động cleanup, nhưng nếu vẫn lỗi:
```bash
sudo ip netns del dbns
sudo ip netns del attns
```

### 4. hping3 not found

```
Error: hping3: command not found
```

**Solution:**
```bash
sudo apt-get install -y hping3
```

### 5. WebSocket connection failed

```
Error: Failed to connect WebSocket
```

**Possible causes:**
- Backend not running
- Port 5000 blocked
- Authentication failed

**Solution:**
- Check backend is running on port 5000
- Check firewall rules
- Verify login credentials (root/123456)

## Advanced Usage

### Custom Configuration

Edit test parameters:

```python
# Change DB configuration
self.db_server_ip = "10.10.0.1"
self.db_port = 5432
self.whitelist_ip = "10.10.0.2"

# Change traffic volume
whitelist_count = 100  # legitimate traffic
random_count = 500     # attack traffic
```

### Custom Nftables Rules

Add more complex rules:

```python
# Rate limiting
subprocess.run([
    "sudo", "ip", "netns", "exec", self.db_ns,
    "nft", "add", "rule", "inet", "dbfilter", "input",
    "tcp", "dport", str(self.db_port),
    "limit", "rate", "over", "100/second",
    "counter", "drop"
])
```

### Export to Different Formats

```python
# CSV export
import csv
with open('results.csv', 'w') as f:
    writer = csv.DictWriter(f, fieldnames=result.__dict__.keys())
    writer.writeheader()
    writer.writerow(asdict(result))
```

## Next Steps

1. **Run test multiple times:**
   - Collect statistical significance
   - Calculate mean, std dev, percentiles

2. **Vary traffic patterns:**
   - Different packet rates
   - Different protocols (UDP, ICMP)
   - Different attack patterns (port scan, SYN flood)

3. **Compare with other tools:**
   - pwru
   - tcpdump
   - bpftrace

4. **Production deployment:**
   - Set up alerts for spike detection
   - Dashboard for real-time monitoring
   - Historical trend analysis

## References

- [nftables wiki](https://wiki.nftables.org/)
- [eBPF documentation](https://ebpf.io/)
- [hping3 manual](http://www.hping.org/manpage.html)
- [Linux network namespaces](https://man7.org/linux/man-pages/man8/ip-netns.8.html)
- [NFT Tracer documentation](../../README.md)

## License

Same as NFT Tracer main project

## Authors

NFT Tracer Development Team

**Last Updated:** 2025-11-28

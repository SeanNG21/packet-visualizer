# Quick Start Guide - Scenario 1

## Mục Đích

Test kịch bản giám sát DB server với:
- ✅ Nftables whitelist (chỉ cho phép 1 IP truy cập DB)
- ✅ Phát hiện IP lạ từ nhiều nguồn khác nhau
- ✅ Đo lường DROP/ACCEPT packets
- ✅ So sánh NFT Tracer vs nftables counters

## Prerequisites

### 1. Cài Đặt Dependencies

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y hping3 nftables iproute2

# Python packages
pip3 install requests python-socketio
```

### 2. Start Backend

**Terminal 1:**
```bash
cd backend
sudo python3 app.py
```

Chờ thấy:
```
✓ NFT Tracer backend is running on http://localhost:5000
```

## Run Test

**Terminal 2:**
```bash
cd tests/scenarios
sudo python3 scenario_1_drop_detection.py
```

## Quá Trình Thực Thi

Script sẽ tự động:

1. **[Cleanup]** Xóa namespace cũ (nếu có)
2. **[1/6]** Tạo network namespaces
   - `dbns`: DB server (10.10.0.1)
   - `attns`: Attacker (10.10.0.2)
   - Kết nối qua veth pair
   - Test ping để verify

3. **[2/6]** Configure nftables trong dbns
   - Whitelist: 10.10.0.2 → 5432 ACCEPT
   - Drop: other IPs → 5432 DROP
   - Established/related ACCEPT

4. **[3/6]** Configure sysctl
   - Disable rp_filter (cho phép IP spoofing)

5. **[4/6]** Run Test với NFT Tracer
   - Start WebSocket connection
   - **Phase 1:** 100 packets hợp lệ (từ 10.10.0.2)
   - **Phase 2:** 500 packets với random source IPs
   - Collect realtime events

6. **[5/6]** Save results
   - JSON results
   - Realtime events
   - Markdown report
   - nft trace log

7. **[6/6]** Cleanup
   - Delete namespaces
   - Clean up veth pairs

## Expected Output

```
================================================================================
TEST RESULTS
================================================================================

Traffic Generated:
  Legitimate (Whitelist): 100 packets
  Attack (Random IPs): 500 packets
  Total Sent: 600 packets

NFT Tracer Detection:
  Total Packets Detected: 583
  Drops Detected: 486 / 500 expected
  Accepts Detected: 97 / 100 expected
  Unique Source IPs: 486
  Verdict Breakdown: {'DROP': 486, 'ACCEPT': 97}

Nftables Counters:
  ACCEPT counter: 100
  DROP counter: 500

Accuracy:
  Drop Detection Accuracy: 97.20%
  Overall Detection Accuracy: 97.17%

Performance:
  CPU Usage: 8.45%
  Execution Time: 35.23s
```

## Xem Kết Quả

### 1. Summary Report

```bash
cat ../results/scenario_1_report.md
```

### 2. JSON Results

```bash
# Full results
cat ../results/scenario_1_results.json | jq

# Just metrics
cat ../results/scenario_1_results.json | jq '.results[0]'
```

### 3. Realtime Events

```bash
# All events
cat ../results/scenario_1_realtime_events.json | jq

# Only DROP events
cat ../results/scenario_1_realtime_events.json | jq '.[] | select(.verdict == "DROP")'

# Count unique IPs
cat ../results/scenario_1_realtime_events.json | jq -r '.[].src_ip' | sort -u | wc -l
```

### 4. Nftables Trace

```bash
# View trace log
cat ../results/nft_monitor_trace.log

# Count drop events
grep "verdict drop" ../results/nft_monitor_trace.log | wc -l
```

## Output Files

```
tests/results/
├── scenario_1_results.json          # Structured metrics
├── scenario_1_realtime_events.json  # Raw WebSocket events
├── scenario_1_report.md             # Human-readable report
└── nft_monitor_trace.log            # Nftables trace output
```

## Troubleshooting

### Backend Not Running

```
✗ Cannot connect to NFT Tracer backend
```

**Fix:**
```bash
# Terminal 1
cd backend
sudo python3 app.py
```

### Permission Denied

```
Error: [Errno 1] Operation not permitted
```

**Fix:**
```bash
sudo python3 scenario_1_drop_detection.py
```

### hping3 Not Found

```
hping3: command not found
```

**Fix:**
```bash
sudo apt-get install -y hping3
```

### Namespace Already Exists

```
Error: Cannot create netns: File exists
```

**Fix:**
```bash
sudo ip netns del dbns
sudo ip netns del attns
# Hoặc script tự động cleanup khi bắt đầu
```

### Login Failed

```
✗ Login failed (HTTP 401)
```

**Fix:**
Check username/password trong code (default: root/123456)

## Understanding Results

### Metrics Explained

**Packets Sent vs Detected:**
- Sent: Số packets hping3 báo cáo gửi
- Detected: Số packets NFT Tracer nhận được qua eBPF
- Có thể khác nhau do:
  - Buffering
  - Rate limiting
  - eBPF event loss

**Verdict Breakdown:**
- DROP: Packets bị nftables drop
- ACCEPT: Packets được nftables accept
- CONTINUE/RETURN: Intermediate verdicts trong chain

**Unique Source IPs:**
- Với --rand-source: mỗi packet có IP khác nhau
- Số lượng = số packets DROP detected
- Demonstrates distributed attack pattern

### Accuracy Calculation

```
Drop Accuracy = (Drops Detected / Expected Drops) × 100%
Overall Accuracy = ((Drops + Accepts Detected) / Total Sent) × 100%
```

**Target:** >95% accuracy

### Comparison with Nftables

```
Detection Rate = (NFT Tracer Count / Nftables Counter) × 100%
```

**Ideal:** ~100% (có thể có small variance do timing)

## Advanced Usage

### Modify Traffic Volume

Edit trong `scenario_1_drop_detection.py`:

```python
# Line ~614-621
whitelist_count = 100   # Change to 200, 500, etc.
random_count = 500      # Change to 1000, 2000, etc.
```

### Change DB Configuration

```python
# Line ~67-69
self.db_server_ip = "10.10.0.1"  # Different subnet
self.db_port = 5432              # Different port
self.whitelist_ip = "10.10.0.2"
```

### Add More Nftables Rules

```python
# Add after line ~276 (in configure_nftables_in_dbns)
subprocess.run([
    "sudo", "ip", "netns", "exec", self.db_ns,
    "nft", "add", "rule", "inet", "dbfilter", "input",
    # Your custom rule here
])
```

## Next Steps

1. **Run Multiple Times**
   ```bash
   for i in {1..5}; do
       sudo python3 scenario_1_drop_detection.py
       mv ../results/scenario_1_results.json ../results/run_$i.json
   done
   ```

2. **Analyze Trends**
   - Compare accuracy across runs
   - Identify performance patterns
   - Statistical analysis

3. **Compare with Other Tools**
   - pwru (if installed)
   - tcpdump
   - bpftrace

4. **Production Deployment**
   - Set up alerts for spike detection
   - Dashboard integration
   - Historical analysis

## Documentation

Full documentation: `SCENARIO_1_README.md`

## Support

Issues: https://github.com/SeanNG21/nft-tracer-app/issues

## License

Same as NFT Tracer main project

# Attack Simulation Test - Hướng Dẫn Sử Dụng

## Mô Tả

Script `scenario_attack_simulation.py` mô phỏng 5 loại tấn công mạng để đánh giá khả năng phát hiện của NFT Tracer theo từng layer trong network stack.

## Các Phase Tấn Công

### Phase A: Port Scan
- **Mục tiêu**: Kiểm tra phát hiện DROP ở Transport layer
- **Phương pháp**: Quét 100 port TCP/UDP ngẫu nhiên (hầu hết đóng)
- **Kỳ vọng phát hiện**:
  - TCP: `tcp_v4_send_reset(sk==NULL)` → `EVENT_TYPE_TCP_DROP`
  - UDP: `icmp_send(type=3, code=3)` → `EVENT_TYPE_UDP_DROP`
- **Tool**: `hping3`
- **Layer mục tiêu**: Transport (TCP/UDP), ICMP

### Phase B: SYN Flood
- **Mục tiêu**: Tấn công TC + Conntrack + Transport
- **Phương pháp**: Gửi 1000 TCP SYN với tốc độ cao (1000 pkt/s)
- **Kỳ vọng phát hiện**:
  - TC: `tcf_classify` + verdict
  - Conntrack: `nf_conntrack_in` có thể drop vì quá nhiều flow
  - Transport: nhiều `TCP_IN`, có thể nhiều reset/drop
- **Tool**: `hping3 --flood`
- **Layer mục tiêu**: TC, Conntrack, Transport

### Phase C: UDP Flood
- **Mục tiêu**: Làm đầy socket receive queue
- **Phương pháp**: Gửi 2000 UDP packets với payload lớn (1400 bytes)
- **Kỳ vọng phát hiện**:
  - `sock_rcvqueue_full` tracepoint
  - `sock_exceed_buf_limit` tracepoint
  - `udp_fail_queue_rcv_skb` tracepoint
  - `EVENT_TYPE_SOCK_DROP`
- **Tool**: `hping3 (UDP mode)`
- **Layer mục tiêu**: Socket, UDP

### Phase D: IP Spoofing
- **Mục tiêu**: Kiểm tra NAT/Conntrack/Routing với IP giả mạo
- **Phương pháp**: Gửi 500 packets với random source IP
- **Kỳ vọng phát hiện**:
  - NAT_PRE_VERDICT có thể DROP
  - Conntrack có thể DROP
  - Routing: `ip_route_input_noref` retval != 0
- **Tool**: `hping3 -a (spoof)`
- **Layer mục tiêu**: NAT PREROUTING, Conntrack, Routing

### Phase E: HTTP Flood
- **Mục tiêu**: Làm đầy socket buffers ở application layer
- **Phương pháp**: Gửi 500 HTTP requests đồng thời
- **Kỳ vọng phát hiện**:
  - `sock_rcvqueue_full`
  - `sock_exceed_buf_limit`
  - `EVENT_TYPE_SOCK_TCP_IN`
  - `EVENT_TYPE_SOCK_DROP`
- **Tool**: Apache Bench (`ab`) hoặc `curl`
- **Layer mục tiêu**: Socket, TCP, Application

## Yêu Cầu Hệ Thống

### Phần mềm cần thiết:
```bash
# Cài đặt các tool tấn công
sudo apt-get update
sudo apt-get install -y hping3 apache2-utils curl

# Cài đặt Python dependencies
pip3 install requests
```

### Quyền truy cập:
- Script cần chạy với quyền `sudo` (hoặc user trong sudoers)
- NFT Tracer backend phải đang chạy

## Cách Sử Dụng

### 1. Khởi động NFT Tracer backend
```bash
cd /path/to/nft-tracer-app/backend
sudo python3 app.py
```

### 2. Chạy script attack simulation
```bash
cd /path/to/nft-tracer-app/tests/scenarios
sudo python3 scenario_attack_simulation.py
```

### 3. Script sẽ:
- Kiểm tra backend availability
- Đăng nhập vào API
- Chạy lần lượt 5 phase tấn công
- Thu thập và phân tích kết quả
- Lưu kết quả vào `tests/results/attack_simulation_results.json`

## Kết Quả

### Console Output
Script sẽ in ra:
- Header mỗi phase với mô tả
- Progress bar khi gửi packets
- Kết quả phát hiện theo layer
- Tổng hợp cuối cùng

### File JSON
Kết quả chi tiết được lưu tại:
```
tests/results/attack_simulation_results.json
```

Cấu trúc JSON:
```json
{
  "test_name": "Attack Simulation - Multi-Phase",
  "timestamp": "2025-12-07T...",
  "total_phases": 5,
  "target_ip": "127.0.0.1",
  "phases": [
    {
      "phase_name": "Phase A - Port Scan",
      "packets_sent": 100,
      "total_events_detected": 95,
      "tcp_drop": 50,
      "udp_drop": 45,
      "verdict_accept": 0,
      "verdict_drop": 95,
      ...
    },
    ...
  ]
}
```

## Tùy Chỉnh

### Thay đổi target IP
Sửa trong `__init__`:
```python
self.target_ip = "192.168.1.100"  # Thay đổi IP mục tiêu
```

### Điều chỉnh số lượng packets
Sửa trong từng phase method:
```python
# Phase A
count = 200  # Thay vì 100

# Phase B
count = 2000  # Thay vì 1000
```

### Thay đổi credentials
```python
self.username = "admin"  # Thay đổi username
self.password = "your_password"  # Thay đổi password
```

## Troubleshooting

### Lỗi: "Cannot connect to backend"
- Đảm bảo NFT Tracer backend đang chạy
- Kiểm tra `localhost:5000` có accessible không

### Lỗi: "hping3: command not found"
```bash
sudo apt-get install hping3
```

### Lỗi: "Permission denied"
- Chạy script với `sudo`:
```bash
sudo python3 scenario_attack_simulation.py
```

### Phase E không hoạt động
- Đảm bảo có web service ở port 80, hoặc
- Script sẽ vẫn tạo connection attempts (test được socket layer)

## Lưu Ý An Toàn

⚠️ **CẢNH BÁO**: Script này sinh traffic tấn công thật!

- **CHỈ sử dụng trên hệ thống test của bạn**
- **KHÔNG chạy trên production**
- **KHÔNG target vào IP/server không phải của bạn**
- Một số ISP có thể block traffic spoofing
- Có thể trigger IDS/IPS nếu chạy trong môi trường có giám sát

## Phân Tích Kết Quả

### Metrics quan trọng

1. **Detection Rate**: `total_events_detected / packets_sent`
   - Cao (>90%) = Tốt, hệ thống phát hiện được hầu hết traffic
   - Thấp (<50%) = Cần kiểm tra eBPF hooks

2. **DROP Rate**: `verdict_drop / total_events`
   - Phase A, B, D: Nên cao (packets bất thường)
   - Phase C, E: Tùy vào policy và socket buffers

3. **Layer Coverage**:
   - Kiểm tra từng layer có events không
   - So sánh với expected layer cho mỗi phase

### Ví dụ phân tích

**Phase A - Port Scan:**
```
Expected:
  - TCP_DROP > 0 (port đóng → RST)
  - UDP_DROP > 0 (port đóng → ICMP unreachable)
  - ICMP events > 0

Actual:
  - TCP_DROP: 50 ✓
  - UDP_DROP: 45 ✓
  - ICMP: 45 ✓
→ Kết luận: Phát hiện tốt
```

**Phase B - SYN Flood:**
```
Expected:
  - Conntrack events > 0
  - TCP_IN >> TCP_DROP (chấp nhận SYN ban đầu)
  - Có thể có TC events nếu có policy

Actual:
  - Conntrack: 950 ✓
  - TCP_IN: 920 ✓
  - TCP_DROP: 10 (do kernel drop)
→ Kết luận: Tracking tốt, ít drop (bình thường)
```

## Mở Rộng

### Thêm phase mới

1. Tạo method mới:
```python
def run_phase_f_custom_attack(self) -> PhaseResult:
    self.print_phase_header("PHASE F", "Your Attack Description")

    # Start session
    session_id = f"phase_f_{int(time.time())}"
    if not self.start_session(session_id):
        return None

    # Your attack code here
    # ...

    # Collect stats
    stats = self.stop_session(session_id)

    # Analyze
    result = self._analyze_phase_stats(...)
    return result
```

2. Gọi trong `main()`:
```python
result_f = tester.run_phase_f_custom_attack()
if result_f:
    tester.results.append(result_f)
```

### Tích hợp với CI/CD

Thêm vào `.gitlab-ci.yml` hoặc `Jenkinsfile`:
```yaml
test_attack_simulation:
  stage: test
  script:
    - cd tests/scenarios
    - sudo python3 scenario_attack_simulation.py
  artifacts:
    paths:
      - tests/results/attack_simulation_results.json
```

## Tham Khảo

- [NFT Tracer Documentation](../README.md)
- [eBPF Hook Points](../../docs/ebpf_hooks.md)
- [hping3 Manual](http://www.hping.org/manpage.html)

## License

Cùng license với NFT Tracer project.

#!/usr/bin/env python3
"""
Kịch Bản Tấn Công Tổng Hợp: Mô Phỏng Các Loại Tấn Công Mạng
============================================================

Mục tiêu: Sinh traffic tấn công để đánh giá khả năng phát hiện của NFT Tracer
theo từng layer:
- GRO (dev_gro_receive)
- TC ingress (tcf_classify)
- NAT PREROUTING / Conntrack@PREROUTING (nf_conntrack_in)
- Routing (ip_route_input_noref)
- Transport TCP/UDP (tcp_v4_rcv, udp4_lib_rcv, tcp_send_reset, icmp_send)
- Socket (tcp_queue_rcv, udp_queue_rcv_skb, sock_rcvqueue_full, etc.)

Các Phase Tấn Công:
  Phase A: Port Scan - kiểm tra drop ở layer Transport (no-port)
  Phase B: SYN Flood - tấn công TC + Conntrack + Transport
  Phase C: UDP Flood - tấn công Socket layer (queue overflow)
  Phase D: IP Spoofing - tấn công NAT/Conntrack/Routing
  Phase E: Application Overload - tấn công Socket layer (HTTP flood)

Author: NFT Tracer Development Team
Date: 2025-12-07
"""

import os
import sys
import time
import json
import subprocess
import requests
import random
from datetime import datetime
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
from collections import defaultdict

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@dataclass
class PhaseResult:
    """Kết quả của một phase tấn công"""
    phase_name: str
    phase_description: str
    target_layers: List[str]  # Các layer mục tiêu
    attack_tool: str  # Tool sử dụng (hping3, nmap, curl, etc.)
    packets_sent: int
    duration_sec: float

    # Kết quả phát hiện
    total_events_detected: int
    tcp_in: int
    tcp_drop: int
    udp_in: int
    udp_drop: int
    icmp_events: int
    conntrack_events: int
    nat_events: int
    routing_events: int
    tc_events: int
    socket_events: int
    sock_drop_events: int

    # Verdict breakdown
    verdict_accept: int
    verdict_drop: int
    verdict_other: int

    timestamp: str


class AttackSimulationTest:
    """Class chính để mô phỏng và đánh giá các tấn công"""

    def __init__(self):
        self.results: List[PhaseResult] = []
        self.nft_tracer_api = "http://localhost:5000/api"

        # Target configuration
        self.target_ip = "127.0.0.1"  # Localhost cho đơn giản
        self.target_ports = [80, 443, 5432, 3306, 22, 53]  # Các port phổ biến

        # Authentication
        self.username = "root"
        self.password = "123456"
        self.access_token = None

        # Results directory
        self.script_dir = os.path.dirname(os.path.abspath(__file__))
        self.tests_dir = os.path.dirname(self.script_dir)
        self.results_dir = os.path.join(self.tests_dir, "results")
        os.makedirs(self.results_dir, exist_ok=True)

        # Session tracking
        self.current_session_id = None
        self.all_events = []

    def print_header(self, title: str):
        """In header đẹp cho từng phase"""
        print("\n" + "=" * 80)
        print(title.center(80))
        print("=" * 80)

    def print_phase_header(self, phase: str, description: str):
        """In header cho phase tấn công"""
        print("\n" + "-" * 80)
        print(f"[{phase}] {description}")
        print("-" * 80)

    def check_backend_availability(self) -> bool:
        """Kiểm tra backend NFT Tracer có đang chạy không"""
        self.print_header("KIỂM TRA HỆ THỐNG")
        print("  ↳ Đang kiểm tra NFT Tracer backend...")

        try:
            response = requests.get(f"{self.nft_tracer_api}/health", timeout=2)
            if response.status_code == 200:
                print("  ✓ NFT Tracer backend đang chạy")
                return True
            else:
                print(f"  ✗ Backend trả về status {response.status_code}")
                return False
        except requests.exceptions.ConnectionError:
            print("  ✗ Không thể kết nối đến backend")
            print("\n  Vui lòng khởi động backend trước:")
            print("    cd backend")
            print("    sudo python3 app.py")
            return False
        except Exception as e:
            print(f"  ✗ Lỗi: {e}")
            return False

    def login(self) -> bool:
        """Đăng nhập để lấy access token"""
        print("  ↳ Đang đăng nhập...")

        try:
            response = requests.post(
                f"{self.nft_tracer_api}/auth/login",
                json={
                    "username": self.username,
                    "password": self.password
                },
                timeout=5
            )

            if response.status_code == 200:
                data = response.json()
                self.access_token = data.get('access_token')
                print("  ✓ Đăng nhập thành công")
                return True
            else:
                print(f"  ✗ Đăng nhập thất bại (HTTP {response.status_code})")
                return False
        except Exception as e:
            print(f"  ✗ Lỗi đăng nhập: {e}")
            return False

    def get_auth_headers(self) -> Dict:
        """Lấy authorization headers"""
        if self.access_token:
            return {"Authorization": f"Bearer {self.access_token}"}
        return {}

    def start_session(self, session_id: str, mode: str = "full") -> bool:
        """Khởi động NFT Tracer session ở chế độ full trace"""
        print(f"  ↳ Đang khởi động session '{session_id}' (mode: {mode})...")

        try:
            response = requests.post(
                f"{self.nft_tracer_api}/sessions",
                json={
                    "mode": mode,
                    "session_id": session_id,
                    "filter": {}
                },
                headers=self.get_auth_headers(),
                timeout=10
            )

            if response.status_code in [200, 201]:
                session_data = response.json()
                self.current_session_id = session_data.get('session_id')
                print(f"  ✓ Session đã khởi động: {self.current_session_id}")
                return True
            else:
                print(f"  ✗ Không thể khởi động session (HTTP {response.status_code})")
                print(f"     Response: {response.text[:200]}")
                return False
        except Exception as e:
            print(f"  ✗ Lỗi khởi động session: {e}")
            return False

    def stop_session(self, session_id: str) -> Dict:
        """Dừng session và lấy thống kê"""
        print(f"  ↳ Đang dừng session '{session_id}'...")

        # Lấy stats trước khi dừng
        stats = self.collect_stats(session_id)

        # Dừng session
        try:
            response = requests.delete(
                f"{self.nft_tracer_api}/sessions/{session_id}",
                headers=self.get_auth_headers(),
                timeout=5
            )

            if response.status_code == 200:
                print(f"  ✓ Session đã dừng")
            else:
                print(f"  ⚠ Lỗi khi dừng session: {response.text[:100]}")
        except Exception as e:
            print(f"  ✗ Lỗi: {e}")

        return stats

    def collect_stats(self, session_id: str) -> Dict:
        """Lấy thống kê từ API"""
        print(f"  ↳ Đang thu thập thống kê...")

        try:
            response = requests.get(
                f"{self.nft_tracer_api}/sessions/{session_id}/stats",
                headers=self.get_auth_headers(),
                timeout=5
            )

            if response.status_code == 200:
                stats = response.json()
                print(f"  ✓ Đã lấy thống kê: {stats.get('total_events', 0)} events")
                return stats
            else:
                print(f"  ⚠ Không lấy được stats: {response.text[:100]}")
                return {}
        except Exception as e:
            print(f"  ✗ Lỗi thu thập stats: {e}")
            return {}

    # ========================================================================
    # PHASE A: Port Scan - Drop ở Transport Layer (No-Port)
    # ========================================================================

    def run_phase_a_port_scan(self) -> PhaseResult:
        """
        Phase A: Port Scan - Quét nhiều port TCP/UDP để kiểm tra drop ở layer Transport

        Mục tiêu:
        - Scan nhiều port KHÔNG có service đang lắng nghe
        - Kỳ vọng:
          + TCP: kprobe tcp_v4_send_reset (sk==NULL) → EVENT_TYPE_TCP_DROP
          + UDP: tracepoint icmp:icmp_send type=3,code=3 → EVENT_TYPE_UDP_DROP

        Tool: hping3 + nmap
        """
        self.print_phase_header("PHASE A", "Port Scan - Phát hiện DROP ở Transport Layer")

        print("\n  📋 Mô tả:")
        print("     - Quét 100 port TCP/UDP ngẫu nhiên")
        print("     - Hầu hết port đóng → kỳ vọng TCP RESET / UDP ICMP Port Unreachable")
        print("     - Layer mục tiêu: Transport (TCP/UDP)")

        # Start session
        session_id = f"phase_a_portscan_{int(time.time())}"
        if not self.start_session(session_id):
            print("  ✗ Không thể khởi động session, bỏ qua phase này")
            return None

        time.sleep(2)

        # Sinh traffic: Quét port TCP
        print("\n  ↳ Đang scan TCP ports với hping3...")
        start_time = time.time()

        tcp_ports_to_scan = random.sample(range(1024, 65535), 50)  # 50 port TCP ngẫu nhiên
        packets_sent = 0

        for port in tcp_ports_to_scan:
            cmd = [
                "sudo", "hping3",
                "-c", "1",  # 1 packet
                "-S",  # SYN flag
                "-p", str(port),
                self.target_ip
            ]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            packets_sent += 1

        print(f"  ✓ Đã gửi {packets_sent} TCP SYN đến {len(tcp_ports_to_scan)} port")

        # Scan UDP ports
        print("  ↳ Đang scan UDP ports với hping3...")
        udp_ports_to_scan = random.sample(range(1024, 65535), 50)  # 50 port UDP ngẫu nhiên

        for port in udp_ports_to_scan:
            cmd = [
                "sudo", "hping3",
                "-c", "1",
                "-2",  # UDP mode
                "-p", str(port),
                self.target_ip
            ]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            packets_sent += 1

        print(f"  ✓ Đã gửi {len(udp_ports_to_scan)} UDP packet")

        duration = time.time() - start_time

        # Đợi xử lý
        time.sleep(3)

        # Thu thập kết quả
        stats = self.stop_session(session_id)
        result = self._analyze_phase_stats(
            phase_name="Phase A - Port Scan",
            description="Quét port TCP/UDP để phát hiện drop ở Transport layer",
            target_layers=["Transport (TCP/UDP)", "ICMP"],
            attack_tool="hping3",
            packets_sent=packets_sent,
            duration=duration,
            stats=stats
        )

        self._print_phase_result(result)
        return result

    # ========================================================================
    # PHASE B: SYN Flood - Tấn công TC + Conntrack + Transport
    # ========================================================================

    def run_phase_b_syn_flood(self) -> PhaseResult:
        """
        Phase B: SYN Flood - Gửi nhiều SYN packet với tần suất cao

        Mục tiêu:
        - Tạo nhiều TCP SYN flood vào một port
        - Kỳ vọng:
          + TC layer: tcf_classify có thể drop nếu có policy
          + Conntrack: nf_conntrack_in có thể drop vì quá nhiều flow
          + Transport: nhiều TCP_IN, có thể nhiều reset/drop

        Tool: hping3 --flood hoặc interval rất nhỏ
        """
        self.print_phase_header("PHASE B", "SYN Flood - Tấn công TC + Conntrack + Transport")

        print("\n  📋 Mô tả:")
        print("     - Gửi 1000 TCP SYN packet với tốc độ cao")
        print("     - Target port: 80 (HTTP)")
        print("     - Layer mục tiêu: TC, Conntrack, Transport")

        # Start session
        session_id = f"phase_b_synflood_{int(time.time())}"
        if not self.start_session(session_id):
            print("  ✗ Không thể khởi động session")
            return None

        time.sleep(2)

        # SYN Flood attack
        print("\n  ↳ Đang gửi SYN flood...")
        start_time = time.time()

        count = 1000
        cmd = [
            "sudo", "hping3",
            "-c", str(count),
            "-i", "u1000",  # 1ms interval → 1000 packets/sec
            "-S",  # SYN flag
            "-p", "80",
            self.target_ip
        ]

        result_proc = subprocess.run(cmd, capture_output=True, text=True)

        # Parse hping3 output để lấy số packet thực tế gửi
        packets_sent = count  # Default
        for line in result_proc.stdout.split('\n'):
            if 'packets transmitted' in line:
                parts = line.split()
                packets_sent = int(parts[0])
                break

        duration = time.time() - start_time
        print(f"  ✓ Đã gửi {packets_sent} SYN packets trong {duration:.2f}s")
        print(f"  ⚡ Tốc độ: {packets_sent/duration:.1f} packets/s")

        # Đợi xử lý
        time.sleep(3)

        # Thu thập kết quả
        stats = self.stop_session(session_id)
        result = self._analyze_phase_stats(
            phase_name="Phase B - SYN Flood",
            description="SYN flood attack vào port 80",
            target_layers=["TC", "Conntrack", "Transport (TCP)"],
            attack_tool="hping3 (flood mode)",
            packets_sent=packets_sent,
            duration=duration,
            stats=stats
        )

        self._print_phase_result(result)
        return result

    # ========================================================================
    # PHASE C: UDP Flood - Tấn công Socket Layer (Queue Overflow)
    # ========================================================================

    def run_phase_c_udp_flood(self) -> PhaseResult:
        """
        Phase C: UDP Flood - Gửi nhiều UDP packet với payload lớn

        Mục tiêu:
        - Làm đầy receive queue của socket
        - Kỳ vọng:
          + sock_rcvqueue_full tracepoint
          + sock_exceed_buf_limit tracepoint
          + udp_fail_queue_rcv_skb tracepoint
          + EVENT_TYPE_SOCK_DROP

        Tool: hping3 UDP mode với data lớn
        """
        self.print_phase_header("PHASE C", "UDP Flood - Tấn công Socket Layer")

        print("\n  📋 Mô tả:")
        print("     - Gửi 2000 UDP packets với payload lớn (1400 bytes)")
        print("     - Target port: 53 (DNS)")
        print("     - Mục tiêu: Làm đầy socket receive queue")
        print("     - Layer mục tiêu: Socket, UDP")

        # Start session
        session_id = f"phase_c_udpflood_{int(time.time())}"
        if not self.start_session(session_id):
            print("  ✗ Không thể khởi động session")
            return None

        time.sleep(2)

        # UDP Flood
        print("\n  ↳ Đang gửi UDP flood...")
        start_time = time.time()

        count = 2000
        cmd = [
            "sudo", "hping3",
            "-c", str(count),
            "-i", "u500",  # 0.5ms interval
            "-2",  # UDP mode
            "-d", "1400",  # 1400 bytes data (gần MTU)
            "-p", "53",
            self.target_ip
        ]

        result_proc = subprocess.run(cmd, capture_output=True, text=True)

        packets_sent = count
        for line in result_proc.stdout.split('\n'):
            if 'packets transmitted' in line:
                parts = line.split()
                packets_sent = int(parts[0])
                break

        duration = time.time() - start_time
        print(f"  ✓ Đã gửi {packets_sent} UDP packets trong {duration:.2f}s")
        print(f"  ⚡ Tốc độ: {packets_sent/duration:.1f} packets/s")
        print(f"  📦 Tổng dung lượng: {(packets_sent * 1400)/(1024*1024):.2f} MB")

        # Đợi xử lý
        time.sleep(3)

        # Thu thập kết quả
        stats = self.stop_session(session_id)
        result = self._analyze_phase_stats(
            phase_name="Phase C - UDP Flood",
            description="UDP flood với payload lớn để làm đầy socket queue",
            target_layers=["Socket", "UDP", "Conntrack"],
            attack_tool="hping3 (UDP mode, large payload)",
            packets_sent=packets_sent,
            duration=duration,
            stats=stats
        )

        self._print_phase_result(result)
        return result

    # ========================================================================
    # PHASE D: IP Spoofing - Tấn công NAT/Conntrack/Routing
    # ========================================================================

    def run_phase_d_ip_spoofing(self) -> PhaseResult:
        """
        Phase D: IP Spoofing - Gửi packet với source IP giả mạo

        Mục tiêu:
        - Kiểm tra phản ứng của NAT PREROUTING / Conntrack
        - Kiểm tra Routing layer (ip_route_input_noref có thể trả lỗi)
        - Kỳ vọng:
          + NAT_PRE_VERDICT có thể DROP
          + Conntrack có thể DROP
          + Routing có thể DROP (invalid source)

        Tool: hping3 -a (spoof source IP)
        """
        self.print_phase_header("PHASE D", "IP Spoofing - Tấn công NAT/Conntrack/Routing")

        print("\n  📋 Mô tả:")
        print("     - Gửi 500 packets với source IP giả mạo ngẫu nhiên")
        print("     - Target port: 22 (SSH)")
        print("     - Layer mục tiêu: NAT PREROUTING, Conntrack, Routing")

        # Start session
        session_id = f"phase_d_spoof_{int(time.time())}"
        if not self.start_session(session_id):
            print("  ✗ Không thể khởi động session")
            return None

        time.sleep(2)

        # IP Spoofing attack
        print("\n  ↳ Đang gửi packets với source IP giả mạo...")
        start_time = time.time()

        packets_sent = 0
        count = 500

        for i in range(count):
            # Sinh random unicast IP (tránh multicast/loopback)
            valid_first = list(range(1, 127)) + list(range(128, 224))
            src_ip = f"{random.choice(valid_first)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"

            cmd = [
                "sudo", "hping3",
                "-c", "1",
                "-a", src_ip,  # Spoof source IP
                "-S",
                "-p", "22",
                self.target_ip
            ]

            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            packets_sent += 1

            # Rate limiting
            time.sleep(0.01)  # 100 packets/s

            if (i + 1) % 100 == 0:
                print(f"    Progress: {i+1}/{count} packets...")

        duration = time.time() - start_time
        print(f"  ✓ Đã gửi {packets_sent} spoofed packets trong {duration:.2f}s")

        # Đợi xử lý
        time.sleep(3)

        # Thu thập kết quả
        stats = self.stop_session(session_id)
        result = self._analyze_phase_stats(
            phase_name="Phase D - IP Spoofing",
            description="Gửi packets với source IP giả mạo",
            target_layers=["NAT PREROUTING", "Conntrack", "Routing"],
            attack_tool="hping3 -a (spoofed source)",
            packets_sent=packets_sent,
            duration=duration,
            stats=stats
        )

        self._print_phase_result(result)
        return result

    # ========================================================================
    # PHASE E: Application Overload - HTTP Flood (Socket Layer)
    # ========================================================================

    def run_phase_e_http_flood(self) -> PhaseResult:
        """
        Phase E: HTTP Flood - Tạo nhiều HTTP connection

        Mục tiêu:
        - Tạo nhiều HTTP request đến web service (nếu có)
        - Làm đầy receive queue / vượt rmem limit
        - Kỳ vọng:
          + sock_rcvqueue_full
          + sock_exceed_buf_limit
          + EVENT_TYPE_SOCK_TCP_IN
          + EVENT_TYPE_SOCK_DROP

        Tool: curl (nhiều lần song song) hoặc ab (Apache Bench)

        Note: Cần có web service ở port 80, nếu không có sẽ tạo
              connection attempts (vẫn test được socket layer)
        """
        self.print_phase_header("PHASE E", "HTTP Flood - Tấn công Socket Layer")

        print("\n  📋 Mô tả:")
        print("     - Gửi 500 HTTP requests đồng thời")
        print("     - Target: localhost:80")
        print("     - Mục tiêu: Làm đầy socket buffers")
        print("     - Layer mục tiêu: Socket, TCP")

        # Start session
        session_id = f"phase_e_httpflood_{int(time.time())}"
        if not self.start_session(session_id):
            print("  ✗ Không thể khởi động session")
            return None

        time.sleep(2)

        # Kiểm tra có ab (Apache Bench) không
        ab_available = subprocess.run(
            ["which", "ab"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        ).returncode == 0

        print("\n  ↳ Đang gửi HTTP flood...")
        start_time = time.time()
        packets_sent = 0

        if ab_available:
            # Dùng Apache Bench nếu có
            print("  ℹ Sử dụng Apache Bench (ab)")
            count = 500
            concurrency = 50

            cmd = [
                "ab",
                "-n", str(count),  # Total requests
                "-c", str(concurrency),  # Concurrent requests
                f"http://{self.target_ip}:80/"
            ]

            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            packets_sent = count
        else:
            # Fallback: Dùng curl nhiều lần
            print("  ℹ Sử dụng curl (ab không có sẵn)")
            count = 500

            processes = []
            for i in range(count):
                proc = subprocess.Popen(
                    ["curl", "-s", "-o", "/dev/null", f"http://{self.target_ip}:80/"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                processes.append(proc)
                packets_sent += 1

                # Rate limiting
                if len(processes) >= 50:  # Max 50 concurrent
                    for p in processes:
                        p.wait()
                    processes = []

                if (i + 1) % 100 == 0:
                    print(f"    Progress: {i+1}/{count} requests...")

            # Wait for remaining
            for p in processes:
                p.wait()

        duration = time.time() - start_time
        print(f"  ✓ Đã gửi {packets_sent} HTTP requests trong {duration:.2f}s")
        print(f"  ⚡ Tốc độ: {packets_sent/duration:.1f} req/s")

        # Đợi xử lý
        time.sleep(3)

        # Thu thập kết quả
        stats = self.stop_session(session_id)
        result = self._analyze_phase_stats(
            phase_name="Phase E - HTTP Flood",
            description="HTTP flood để làm đầy socket buffers",
            target_layers=["Socket", "TCP", "Application"],
            attack_tool="ab/curl",
            packets_sent=packets_sent,
            duration=duration,
            stats=stats
        )

        self._print_phase_result(result)
        return result

    # ========================================================================
    # Helper Methods - Phân Tích Kết Quả
    # ========================================================================

    def _analyze_phase_stats(self, phase_name: str, description: str,
                            target_layers: List[str], attack_tool: str,
                            packets_sent: int, duration: float,
                            stats: Dict) -> PhaseResult:
        """
        Phân tích stats từ API và tạo PhaseResult

        Note: Tùy vào API của NFT Tracer, các trường có thể khác nhau.
        Đây là ví dụ generic, bạn cần điều chỉnh theo API thực tế.
        """
        # Extract metrics từ stats
        # Giả định API trả về các trường như:
        # - total_events
        # - event_types: {TCP_IN: X, TCP_DROP: Y, ...}
        # - verdict_counts: {ACCEPT: X, DROP: Y, ...}
        # - layer_counts: {Transport: X, Socket: Y, ...}

        total_events = stats.get('total_events', 0)

        # Event types breakdown
        event_types = stats.get('event_types', {})
        tcp_in = event_types.get('TCP_IN', 0) + event_types.get('EVENT_TYPE_TCP_IN', 0)
        tcp_drop = event_types.get('TCP_DROP', 0) + event_types.get('EVENT_TYPE_TCP_DROP', 0)
        udp_in = event_types.get('UDP_IN', 0) + event_types.get('EVENT_TYPE_UDP_IN', 0)
        udp_drop = event_types.get('UDP_DROP', 0) + event_types.get('EVENT_TYPE_UDP_DROP', 0)
        icmp_events = event_types.get('ICMP', 0) + event_types.get('EVENT_TYPE_ICMP', 0)

        conntrack_events = event_types.get('CONNTRACK', 0) + event_types.get('EVENT_TYPE_CONNTRACK', 0)
        nat_events = event_types.get('NAT', 0) + event_types.get('EVENT_TYPE_NAT', 0)
        routing_events = event_types.get('ROUTING', 0) + event_types.get('EVENT_TYPE_ROUTE', 0)
        tc_events = event_types.get('TC', 0) + event_types.get('EVENT_TYPE_TC', 0)

        socket_events = event_types.get('SOCKET', 0) + event_types.get('EVENT_TYPE_SOCK_TCP_IN', 0) + event_types.get('EVENT_TYPE_SOCK_UDP_IN', 0)
        sock_drop_events = event_types.get('SOCK_DROP', 0) + event_types.get('EVENT_TYPE_SOCK_DROP', 0)

        # Verdict breakdown
        verdict_counts = stats.get('verdict_counts', {})
        verdict_accept = verdict_counts.get('ACCEPT', 0) + verdict_counts.get('NF_ACCEPT', 0)
        verdict_drop = verdict_counts.get('DROP', 0) + verdict_counts.get('NF_DROP', 0)
        verdict_other = total_events - verdict_accept - verdict_drop

        return PhaseResult(
            phase_name=phase_name,
            phase_description=description,
            target_layers=target_layers,
            attack_tool=attack_tool,
            packets_sent=packets_sent,
            duration_sec=duration,
            total_events_detected=total_events,
            tcp_in=tcp_in,
            tcp_drop=tcp_drop,
            udp_in=udp_in,
            udp_drop=udp_drop,
            icmp_events=icmp_events,
            conntrack_events=conntrack_events,
            nat_events=nat_events,
            routing_events=routing_events,
            tc_events=tc_events,
            socket_events=socket_events,
            sock_drop_events=sock_drop_events,
            verdict_accept=verdict_accept,
            verdict_drop=verdict_drop,
            verdict_other=verdict_other,
            timestamp=datetime.now().isoformat()
        )

    def _print_phase_result(self, result: PhaseResult):
        """In kết quả của một phase"""
        if not result:
            return

        print("\n  📊 KẾT QUẢ PHASE:")
        print(f"     ├─ Packets gửi: {result.packets_sent}")
        print(f"     ├─ Thời gian: {result.duration_sec:.2f}s")
        print(f"     ├─ Tốc độ: {result.packets_sent/result.duration_sec:.1f} pkt/s")
        print(f"     └─ Events phát hiện: {result.total_events_detected}")

        print("\n  🎯 PHÂN TÍCH THEO LAYER:")
        if result.tcp_in > 0 or result.tcp_drop > 0:
            print(f"     └─ TCP: IN={result.tcp_in}, DROP={result.tcp_drop}")
        if result.udp_in > 0 or result.udp_drop > 0:
            print(f"     └─ UDP: IN={result.udp_in}, DROP={result.udp_drop}")
        if result.icmp_events > 0:
            print(f"     └─ ICMP: {result.icmp_events} events")
        if result.conntrack_events > 0:
            print(f"     └─ Conntrack: {result.conntrack_events} events")
        if result.nat_events > 0:
            print(f"     └─ NAT: {result.nat_events} events")
        if result.routing_events > 0:
            print(f"     └─ Routing: {result.routing_events} events")
        if result.tc_events > 0:
            print(f"     └─ TC: {result.tc_events} events")
        if result.socket_events > 0:
            print(f"     └─ Socket: IN={result.socket_events}, DROP={result.sock_drop_events}")

        print("\n  ⚖️  VERDICT:")
        print(f"     ├─ ACCEPT: {result.verdict_accept}")
        print(f"     ├─ DROP: {result.verdict_drop}")
        print(f"     └─ Other: {result.verdict_other}")

        # Tỷ lệ phát hiện
        if result.packets_sent > 0:
            detection_rate = (result.total_events_detected / result.packets_sent) * 100
            print(f"\n  ✅ Tỷ lệ phát hiện: {detection_rate:.1f}%")

    def analyze_all_results(self):
        """Phân tích tổng hợp tất cả các phase"""
        self.print_header("PHÂN TÍCH TỔNG HỢP")

        if not self.results:
            print("  ⚠ Không có kết quả để phân tích")
            return

        print(f"\n  Tổng số phase đã chạy: {len(self.results)}\n")

        # Tổng hợp metrics
        total_packets = sum(r.packets_sent for r in self.results)
        total_events = sum(r.total_events_detected for r in self.results)
        total_drops = sum(r.verdict_drop for r in self.results)
        total_accepts = sum(r.verdict_accept for r in self.results)

        print("  📊 TỔNG QUAN:")
        print(f"     ├─ Tổng packets gửi: {total_packets}")
        print(f"     ├─ Tổng events phát hiện: {total_events}")
        print(f"     ├─ Tổng DROP: {total_drops}")
        print(f"     └─ Tổng ACCEPT: {total_accepts}")

        # Breakdown theo phase
        print("\n  📋 CHI TIẾT TỪNG PHASE:")
        for i, result in enumerate(self.results, 1):
            drop_rate = (result.verdict_drop / result.packets_sent * 100) if result.packets_sent > 0 else 0
            print(f"\n     [{i}] {result.phase_name}")
            print(f"         Tool: {result.attack_tool}")
            print(f"         Packets: {result.packets_sent} | Events: {result.total_events_detected}")
            print(f"         DROP rate: {drop_rate:.1f}% | Duration: {result.duration_sec:.2f}s")
            print(f"         Target layers: {', '.join(result.target_layers)}")

        # Layer analysis
        print("\n  🎯 PHÂN TÍCH THEO LAYER:")
        layer_summary = {
            'TCP': sum(r.tcp_in + r.tcp_drop for r in self.results),
            'UDP': sum(r.udp_in + r.udp_drop for r in self.results),
            'ICMP': sum(r.icmp_events for r in self.results),
            'Conntrack': sum(r.conntrack_events for r in self.results),
            'NAT': sum(r.nat_events for r in self.results),
            'Routing': sum(r.routing_events for r in self.results),
            'TC': sum(r.tc_events for r in self.results),
            'Socket': sum(r.socket_events + r.sock_drop_events for r in self.results)
        }

        for layer, count in layer_summary.items():
            if count > 0:
                print(f"     └─ {layer}: {count} events")

        print("\n  💡 KẾT LUẬN:")
        detection_rate = (total_events / total_packets * 100) if total_packets > 0 else 0
        print(f"     - Tỷ lệ phát hiện tổng thể: {detection_rate:.1f}%")
        print(f"     - Tỷ lệ DROP: {(total_drops/total_events*100):.1f}% của tổng events" if total_events > 0 else "     - Không có events")
        print(f"     - NFT Tracer đã theo dõi thành công {len(self.results)} loại tấn công khác nhau")

    def save_results_to_json(self):
        """Lưu kết quả ra file JSON"""
        output_file = os.path.join(self.results_dir, "attack_simulation_results.json")

        data = {
            'test_name': 'Attack Simulation - Multi-Phase',
            'timestamp': datetime.now().isoformat(),
            'total_phases': len(self.results),
            'target_ip': self.target_ip,
            'phases': [asdict(r) for r in self.results]
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        print(f"\n  ✓ Kết quả đã lưu vào: {output_file}")


def main():
    """Main entry point"""
    tester = AttackSimulationTest()

    try:
        # Kiểm tra backend
        if not tester.check_backend_availability():
            print("\n⚠ Backend không khả dụng. Dừng test.")
            return

        # Login
        if not tester.login():
            print("\n⚠ Không thể đăng nhập. Dừng test.")
            return

        tester.print_header("BẮT ĐẦU CÁC PHASE TẤN CÔNG")
        print("\n  Hệ thống sẽ chạy 5 phase tấn công:")
        print("    [A] Port Scan - Transport Layer")
        print("    [B] SYN Flood - TC + Conntrack + Transport")
        print("    [C] UDP Flood - Socket Layer")
        print("    [D] IP Spoofing - NAT + Conntrack + Routing")
        print("    [E] HTTP Flood - Socket + Application Layer")

        input("\n  Nhấn ENTER để bắt đầu...")

        # Chạy từng phase
        print("\n")

        # Phase A
        result_a = tester.run_phase_a_port_scan()
        if result_a:
            tester.results.append(result_a)

        time.sleep(2)

        # Phase B
        result_b = tester.run_phase_b_syn_flood()
        if result_b:
            tester.results.append(result_b)

        time.sleep(2)

        # Phase C
        result_c = tester.run_phase_c_udp_flood()
        if result_c:
            tester.results.append(result_c)

        time.sleep(2)

        # Phase D
        result_d = tester.run_phase_d_ip_spoofing()
        if result_d:
            tester.results.append(result_d)

        time.sleep(2)

        # Phase E
        result_e = tester.run_phase_e_http_flood()
        if result_e:
            tester.results.append(result_e)

        # Phân tích tổng hợp
        tester.analyze_all_results()

        # Lưu kết quả
        tester.save_results_to_json()

    except KeyboardInterrupt:
        print("\n\n⚠ Test bị gián đoạn bởi người dùng")

    except Exception as e:
        print(f"\n\n✗ Lỗi trong quá trình test: {e}")
        import traceback
        traceback.print_exc()

    finally:
        print("\n" + "=" * 80)
        print("HOÀN THÀNH".center(80))
        print("=" * 80)
        print(f"\n📁 Kết quả đã lưu tại: {tester.results_dir}")
        print("\n✅ Test attack simulation hoàn tất!")


if __name__ == "__main__":
    main()

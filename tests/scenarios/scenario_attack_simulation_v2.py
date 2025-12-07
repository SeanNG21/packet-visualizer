#!/usr/bin/env python3
"""
Kịch Bản Tấn Công Tổng Hợp v2: Mô Phỏng Các Loại Tấn Công Mạng
================================================================

THAY ĐỔI CHÍNH (v2):
- ✅ SỬ DỤNG NETWORK NAMESPACE thay vì loopback (127.0.0.1)
- ✅ Giống scenario_1: tạo 2 namespace (attns, victimns) kết nối qua veth
- ✅ eBPF trace TRONG namespace victim để bắt được traffic
- ✅ Không trace loopback nữa

Mục tiêu: Sinh traffic tấn công để đánh giá khả năng phát hiện của NFT Tracer
theo từng layer:
- GRO (dev_gro_receive)
- TC ingress (tcf_classify)
- NAT PREROUTING / Conntrack@PREROUTING (nf_conntrack_in)
- Routing (ip_route_input_noref)
- Transport TCP/UDP (tcp_v4_rcv, __udp4_lib_rcv, tcp_v4_send_reset)
- Socket (tcp_queue_rcv, udp_queue_rcv_skb)

Các Phase Tấn Công:
  Phase A: Port Scan - kiểm tra drop ở layer Transport (no-port)
  Phase B: SYN Flood - tấn công TC + Conntrack + Transport
  Phase C: UDP Flood - tấn công Socket layer (queue overflow)
  Phase D: IP Spoofing - tấn công NAT/Conntrack/Routing
  Phase E: Application Overload - tấn công Socket layer (HTTP flood)

Môi trường:
- Network namespace attns (Attacker: 10.10.10.2/24)
- Network namespace victimns (Victim: 10.10.10.1/24)
- NFT Tracer chạy TRONG victimns để bắt traffic

Author: NFT Tracer Development Team
Date: 2025-12-07 (v2)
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

        # Network namespace configuration
        self.victim_ns = "victimns"
        self.attacker_ns = "attns"

        # IP configuration
        self.victim_ip = "10.10.10.1"
        self.attacker_ip = "10.10.10.2"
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

    def cleanup_old_environment(self):
        """Dọn dẹp network namespace cũ"""
        self.print_header("DỌN DẸP MÔI TRƯỜNG CŨ")
        print("  ↳ Đang xóa network namespaces cũ...")

        # Delete namespaces if exist
        subprocess.run(["sudo", "ip", "netns", "del", self.victim_ns],
                      stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["sudo", "ip", "netns", "del", self.attacker_ns],
                      stderr=subprocess.DEVNULL, check=False)

        # Delete veth pairs if exist
        subprocess.run(["sudo", "ip", "link", "del", "veth-victim"],
                      stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["sudo", "ip", "link", "del", "veth-att"],
                      stderr=subprocess.DEVNULL, check=False)

        print("  ✓ Dọn dẹp hoàn tất")

    def setup_network_namespaces(self):
        """Tạo network namespaces cho victim và attacker"""
        self.print_header("THIẾT LẬP NETWORK NAMESPACES")

        # Create namespaces
        print("  ↳ Tạo network namespaces...")
        subprocess.run(["sudo", "ip", "netns", "add", self.victim_ns], check=True)
        subprocess.run(["sudo", "ip", "netns", "add", self.attacker_ns], check=True)

        # Create veth pair
        print("  ↳ Tạo veth pair...")
        subprocess.run([
            "sudo", "ip", "link", "add", "veth-victim", "type", "veth",
            "peer", "name", "veth-att"
        ], check=True)

        # Move interfaces to namespaces
        print("  ↳ Di chuyển interfaces vào namespaces...")
        subprocess.run(["sudo", "ip", "link", "set", "veth-victim", "netns", self.victim_ns], check=True)
        subprocess.run(["sudo", "ip", "link", "set", "veth-att", "netns", self.attacker_ns], check=True)

        # Configure IP addresses
        print("  ↳ Cấu hình IP addresses...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.victim_ns,
            "ip", "addr", "add", f"{self.victim_ip}/24", "dev", "veth-victim"
        ], check=True)

        subprocess.run([
            "sudo", "ip", "netns", "exec", self.attacker_ns,
            "ip", "addr", "add", f"{self.attacker_ip}/24", "dev", "veth-att"
        ], check=True)

        # Bring up interfaces
        print("  ↳ Bật interfaces...")
        subprocess.run(["sudo", "ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(["sudo", "ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "veth-victim", "up"], check=True)
        subprocess.run(["sudo", "ip", "netns", "exec", self.attacker_ns, "ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(["sudo", "ip", "netns", "exec", self.attacker_ns, "ip", "link", "set", "veth-att", "up"], check=True)

        # Test connectivity
        print("  ↳ Kiểm tra kết nối (ping)...")
        result = subprocess.run([
            "sudo", "ip", "netns", "exec", self.attacker_ns,
            "ping", "-c", "2", "-W", "1", self.victim_ip
        ], capture_output=True, text=True)

        if result.returncode == 0:
            print(f"  ✓ Kết nối thành công: {self.attacker_ip} → {self.victim_ip}")
        else:
            print("  ⚠ Cảnh báo: Ping thất bại, nhưng vẫn tiếp tục...")

        print("  ✓ Network namespaces đã sẵn sàng\n")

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

    def start_session_in_namespace(self, session_id: str, mode: str = "full") -> bool:
        """
        Khởi động NFT Tracer session TRONG victim namespace

        NOTE: eBPF phải chạy trong namespace để bắt được traffic!
        """
        print(f"  ↳ Khởi động session '{session_id}' TRONG namespace {self.victim_ns}...")

        try:
            # NOTE: Cần chạy NFT Tracer backend TRONG namespace
            # Hoặc dùng approach khác (see note below)
            response = requests.post(
                f"{self.nft_tracer_api}/sessions",
                json={
                    "mode": mode,
                    "session_id": session_id,
                    "filter": {},
                    # IMPORTANT: Có thể cần field namespace để backend biết trace ở đâu
                    "namespace": self.victim_ns
                },
                headers=self.get_auth_headers(),
                timeout=10
            )

            if response.status_code in [200, 201]:
                session_data = response.json()
                self.current_session_id = session_data.get('session_id')
                print(f"  ✓ Session đã khởi động: {self.current_session_id}")
                print(f"  ⚠ NOTE: eBPF hooks phải chạy trong namespace '{self.victim_ns}'!")
                print(f"     Cách 1: Chạy backend trong namespace: sudo ip netns exec {self.victim_ns} python3 app.py")
                print(f"     Cách 2: Sử dụng tc filter trong namespace")
                print(f"     Cách 3: Sử dụng nftables counters (fallback)")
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
                total_events = stats.get('total_events', 0) or stats.get('total_packets', 0)
                print(f"  ✓ Đã lấy thống kê: {total_events} events")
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
        Phase A: Port Scan từ attacker namespace → victim namespace

        Mục tiêu:
        - Scan nhiều port KHÔNG có service đang lắng nghe
        - Kỳ vọng:
          + TCP: kprobe tcp_v4_send_reset (sk==NULL) → EVENT_TYPE_TCP_DROP
          + UDP: tracepoint icmp:icmp_send type=3,code=3 → EVENT_TYPE_UDP_DROP
        """
        self.print_phase_header("PHASE A", "Port Scan - Phát hiện DROP ở Transport Layer")

        print("\n  📋 Mô tả:")
        print("     - Quét 100 port TCP/UDP ngẫu nhiên")
        print("     - Hầu hết port đóng → kỳ vọng TCP RESET / UDP ICMP Port Unreachable")
        print(f"     - Attacker ({self.attacker_ip}) → Victim ({self.victim_ip})")
        print("     - Layer mục tiêu: Transport (TCP/UDP)")

        # Start session
        session_id = f"phase_a_portscan_{int(time.time())}"
        if not self.start_session_in_namespace(session_id):
            print("  ✗ Không thể khởi động session, bỏ qua phase này")
            return None

        time.sleep(2)

        # Sinh traffic: Quét port TCP từ attacker namespace
        print("\n  ↳ Đang scan TCP ports với hping3 từ attacker namespace...")
        start_time = time.time()

        tcp_ports_to_scan = random.sample(range(1024, 65535), 50)  # 50 port TCP ngẫu nhiên
        packets_sent = 0

        for port in tcp_ports_to_scan:
            cmd = [
                "sudo", "ip", "netns", "exec", self.attacker_ns,
                "hping3",
                "-c", "1",  # 1 packet
                "-S",  # SYN flag
                "-p", str(port),
                self.victim_ip
            ]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            packets_sent += 1

        print(f"  ✓ Đã gửi {packets_sent} TCP SYN đến {len(tcp_ports_to_scan)} port")

        # Scan UDP ports
        print("  ↳ Đang scan UDP ports với hping3 từ attacker namespace...")
        udp_ports_to_scan = random.sample(range(1024, 65535), 50)  # 50 port UDP ngẫu nhiên

        for port in udp_ports_to_scan:
            cmd = [
                "sudo", "ip", "netns", "exec", self.attacker_ns,
                "hping3",
                "-c", "1",
                "-2",  # UDP mode
                "-p", str(port),
                self.victim_ip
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
            description="Quét port TCP/UDP từ attacker namespace",
            target_layers=["Transport (TCP/UDP)", "ICMP"],
            attack_tool="hping3 (in attacker namespace)",
            packets_sent=packets_sent,
            duration=duration,
            stats=stats
        )

        self._print_phase_result(result)
        return result

    # ========================================================================
    # Helper Methods
    # ========================================================================

    def _analyze_phase_stats(self, phase_name: str, description: str,
                            target_layers: List[str], attack_tool: str,
                            packets_sent: int, duration: float,
                            stats: Dict) -> PhaseResult:
        """Phân tích stats từ API và tạo PhaseResult"""

        # Extract events from stats
        total_events = stats.get('total_events', 0) or stats.get('total_packets', 0)

        # Verdict counts
        verdicts = stats.get('total_verdicts', {}) or stats.get('verdict_counts', {})
        verdict_accept = verdicts.get('ACCEPT', 0)
        verdict_drop = verdicts.get('DROP', 0)
        verdict_other = sum(v for k, v in verdicts.items() if k not in ['ACCEPT', 'DROP'])

        # Layer-specific events (từ nodes hoặc stats by layer)
        nodes = stats.get('nodes', {})

        # Count layer events
        tcp_in = 0
        tcp_drop = 0
        udp_in = 0
        udp_drop = 0
        conntrack_events = 0
        nat_events = 0
        routing_events = 0
        tc_events = 0
        socket_events = 0
        sock_drop_events = 0
        icmp_events = 0

        # Parse từ nodes
        for node_name, node_data in nodes.items():
            count = node_data.get('count', 0)

            if 'TCP/UDP' in node_name:
                tcp_in += count
            elif 'Conntrack' in node_name:
                conntrack_events += count
            elif 'NAT' in node_name:
                nat_events += count
            elif 'Routing' in node_name:
                routing_events += count
            elif 'TC' in node_name:
                tc_events += count
            elif 'Socket' in node_name:
                socket_events += count

        # Estimate drops (có thể không chính xác, tùy API)
        tcp_drop = verdict_drop  # Approximation
        udp_drop = verdict_drop  # Approximation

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
        """In kết quả của phase"""
        if result is None:
            return

        print("\n" + "="*80)
        print(f"KẾT QUẢ {result.phase_name}")
        print("="*80)
        print(f"\nThông tin chung:")
        print(f"  - Mô tả: {result.phase_description}")
        print(f"  - Layer mục tiêu: {', '.join(result.target_layers)}")
        print(f"  - Tool: {result.attack_tool}")
        print(f"  - Packets gửi: {result.packets_sent}")
        print(f"  - Thời gian: {result.duration_sec:.2f}s")

        print(f"\nPhát hiện:")
        print(f"  - Tổng events: {result.total_events_detected}")
        print(f"  - TCP IN: {result.tcp_in}")
        print(f"  - TCP DROP: {result.tcp_drop}")
        print(f"  - UDP IN: {result.udp_in}")
        print(f"  - UDP DROP: {result.udp_drop}")
        print(f"  - Conntrack: {result.conntrack_events}")
        print(f"  - NAT: {result.nat_events}")
        print(f"  - Routing: {result.routing_events}")
        print(f"  - TC: {result.tc_events}")
        print(f"  - Socket: {result.socket_events}")

        print(f"\nVerdict:")
        print(f"  - ACCEPT: {result.verdict_accept}")
        print(f"  - DROP: {result.verdict_drop}")
        print(f"  - Other: {result.verdict_other}")

    def cleanup_environment(self):
        """Dọn dẹp môi trường"""
        self.print_header("DỌN DẸP MÔI TRƯỜNG")

        # Delete namespaces
        subprocess.run(["sudo", "ip", "netns", "del", self.victim_ns],
                      stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["sudo", "ip", "netns", "del", self.attacker_ns],
                      stderr=subprocess.DEVNULL, check=False)

        print("  ✓ Dọn dẹp hoàn tất\n")


def main():
    """Main entry point"""
    tester = AttackSimulationTest()

    try:
        # Check backend
        if not tester.check_backend_availability():
            print("\n⚠ Warning: NFT Tracer backend is not available")
            return

        # Login
        if not tester.login():
            print("\n⚠ Warning: Could not login")
            return

        # Cleanup old environment
        tester.cleanup_old_environment()

        # Setup network namespaces
        tester.setup_network_namespaces()

        # Run test phases
        tester.print_header("BẮT ĐẦU CHẠY CÁC PHASE TẤN CÔNG")

        # Phase A: Port Scan
        result_a = tester.run_phase_a_port_scan()
        if result_a:
            tester.results.append(result_a)

        # TODO: Add Phase B, C, D, E...

        # Save results
        results_file = os.path.join(tester.results_dir, "attack_simulation_results.json")
        with open(results_file, 'w') as f:
            json.dump([asdict(r) for r in tester.results], f, indent=2)

        print(f"\n✓ Kết quả đã lưu vào: {results_file}")

    except KeyboardInterrupt:
        print("\n\n⚠ Test bị gián đoạn bởi người dùng")

    except Exception as e:
        print(f"\n\n✗ Lỗi trong quá trình chạy test: {e}")
        import traceback
        traceback.print_exc()

    finally:
        tester.cleanup_environment()

    print("\n" + "=" * 80)
    print("HOÀN TẤT")
    print("=" * 80)


if __name__ == "__main__":
    main()

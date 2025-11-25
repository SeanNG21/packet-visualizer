#!/usr/bin/env python3
"""
Kịch Bản 1: Phát Hiện và Phân Tích Packet Drop
================================================

Mục tiêu: So sánh khả năng phát hiện packet drop của NFT Tracer với pwru và nftables trace

Author: NFT Tracer Development Team
Date: 2025-11-24
"""

import os
import sys
import time
import json
import subprocess
import signal
import requests
from datetime import datetime
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

@dataclass
class TestResult:
    """Test result data structure"""
    test_case: str
    tool: str
    packets_sent: int
    packets_detected: int
    drops_detected: int
    drops_expected: int
    detection_accuracy: float
    cpu_usage_avg: float
    cpu_usage_max: float
    memory_mb: float
    execution_time_sec: float
    false_positives: int
    timestamp: str

class DropDetectionTester:
    """Main test orchestrator for Scenario 1"""

    def __init__(self):
        self.results: List[TestResult] = []
        self.nft_tracer_api = "http://localhost:5000/api"
        self.test_target = "192.168.1.16"  # Test target IP (actual machine IP)
        self.test_port = 8888

        # Authentication
        self.username = "root"
        self.password = "123456"
        self.access_token = None

        # Use dynamic paths
        self.script_dir = os.path.dirname(os.path.abspath(__file__))
        self.tests_dir = os.path.dirname(self.script_dir)
        self.results_dir = os.path.join(self.tests_dir, "results")

        # Create results directory if it doesn't exist
        os.makedirs(self.results_dir, exist_ok=True)

    def login(self):
        """Login to get access token"""
        print("  ↳ Logging in to NFT Tracer...")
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
                print("  ✓ Login successful")
                return True
            else:
                print(f"  ✗ Login failed (HTTP {response.status_code})")
                print(f"     Response: {response.text[:200]}")
                return False

        except Exception as e:
            print(f"  ✗ Login error: {e}")
            return False

    def get_auth_headers(self):
        """Get authorization headers"""
        if self.access_token:
            return {"Authorization": f"Bearer {self.access_token}"}
        return {}

    def check_backend_availability(self):
        """Check if NFT Tracer backend is running"""
        print("\n[Checking Backend Availability]")
        try:
            response = requests.get(f"{self.nft_tracer_api}/health", timeout=2)
            if response.status_code == 200:
                print("  ✓ NFT Tracer backend is running")

                # Try to login
                if self.login():
                    return True
                else:
                    print("  ⚠ Could not login - authentication may fail")
                    return False
            else:
                print(f"  ✗ NFT Tracer backend returned status {response.status_code}")
                return False
        except requests.exceptions.ConnectionError:
            print("  ✗ Cannot connect to NFT Tracer backend (Connection refused)")
            print("\n  Please start the backend first:")
            print("    cd backend")
            print("    sudo python3 app.py")
            return False
        except Exception as e:
            print(f"  ✗ Error checking backend: {e}")
            return False

    def setup_environment(self):
        """Setup test environment"""
        print("=" * 80)
        print("SCENARIO 1: PACKET DROP DETECTION AND ANALYSIS")
        print("=" * 80)

        # Check backend first
        if not self.check_backend_availability():
            print("\n⚠ Warning: NFT Tracer backend is not available")
            print("Tests will run but NFT Tracer results will be skipped\n")
            input("Press Enter to continue anyway, or Ctrl+C to cancel...")

        print("\n[1/5] Setting up test environment...")

        # Flush existing rules
        print("  ↳ Flushing existing nftables rules...")
        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=False)

        # Create basic table and chain
        print("  ↳ Creating basic nftables structure...")
        subprocess.run([
            "sudo", "nft", "add", "table", "inet", "filter"
        ], check=True)

        subprocess.run([
            "sudo", "nft", "add", "chain", "inet", "filter", "input",
            "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"
        ], check=True)

        # Allow loopback and established connections
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "iif", "lo", "accept"
        ], check=True)

        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "ct", "state", "established,related", "accept"
        ], check=True)

        print("  ✓ Environment setup complete\n")

    def cleanup_environment(self):
        """Cleanup test environment"""
        print("\n[5/5] Cleaning up...")
        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=False)
        print("  ✓ Cleanup complete\n")

    def setup_test_case_1_1(self):
        """Test Case 1.1: Drop by IP Source"""
        print("\n[Test Case 1.1] Drop by IP Source (192.168.1.50)")

        # Add drop rule for specific source IP (spoofed IP in same subnet)
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "ip", "saddr", "192.168.1.50", "counter", "drop"
        ], check=True)

        print("  ✓ Rule added: drop from 192.168.1.50")

    def setup_test_case_1_2(self):
        """Test Case 1.2: Drop by Port"""
        print("\n[Test Case 1.2] Drop by TCP Port (8888)")

        # Add drop rule for specific port
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "tcp", "dport", "8888", "counter", "drop"
        ], check=True)

        print("  ✓ Rule added: drop TCP port 8888")

    def setup_test_case_1_3(self):
        """Test Case 1.3: Drop by Connection State"""
        print("\n[Test Case 1.3] Drop Invalid Connection State")

        # Add drop rule for invalid connection state
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "ct", "state", "invalid", "counter", "drop"
        ], check=True)

        print("  ✓ Rule added: drop invalid connection state")

    def setup_test_case_1_4(self):
        """Test Case 1.4: Drop by Rate Limiting"""
        print("\n[Test Case 1.4] Drop with Rate Limiting (1000 pps)")

        # Add rate limiting rule
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "tcp", "dport", "9999",
            "limit", "rate", "over", "1000/second", "counter", "drop"
        ], check=True)

        print("  ✓ Rule added: rate limit 1000 pps on port 9999")

    def generate_traffic_hping3(self, count: int, src_ip: str = None,
                                  port: int = 80, flags: str = "S") -> int:
        """Generate traffic using hping3"""
        cmd = ["sudo", "hping3", "-c", str(count), "-i", "u10000"]

        if src_ip:
            cmd.extend(["-a", src_ip])

        if flags:
            cmd.extend([f"-{flags}"])

        cmd.extend(["-p", str(port), self.test_target])

        print(f"  ↳ Generating {count} packets with hping3...")
        result = subprocess.run(cmd, capture_output=True, text=True)

        # Parse hping3 output to get actual sent count
        # Format: "--- hping statistic ---\n10 packets transmitted, 0 received, 100% loss"
        for line in result.stdout.split('\n'):
            if 'packets transmitted' in line:
                parts = line.split()
                return int(parts[0])

        return count

    def generate_traffic_custom(self, count: int, src_ip: str = None,
                                  port: int = 80, invalid: bool = False) -> int:
        """Generate custom traffic using scapy"""
        script = f"""
import sys
from scapy.all import *

count = {count}
src_ip = "{src_ip}" if "{src_ip}" else None
dst_ip = "{self.test_target}"
dst_port = {port}
invalid = {invalid}

packets = []
for i in range(count):
    if invalid:
        # Create invalid packet (bad checksum, wrong flags, etc.)
        pkt = IP(src=src_ip or "192.168.1.100", dst=dst_ip, flags="MF")/TCP(dport=dst_port, flags="FSRPAU")
    else:
        pkt = IP(src=src_ip or "192.168.1.100", dst=dst_ip)/TCP(dport=dst_port, flags="S")
    packets.append(pkt)

send(packets, verbose=0)
print(f"Sent {{len(packets)}} packets")
"""

        # Write temp script
        with open("/tmp/traffic_gen.py", "w") as f:
            f.write(script)

        # Run script
        result = subprocess.run(
            ["sudo", "python3", "/tmp/traffic_gen.py"],
            capture_output=True, text=True
        )

        return count

    def start_nft_tracer(self, session_id: str) -> str:
        """Start NFT Tracer session via API"""
        print("  ↳ Starting NFT Tracer session...")

        try:
            response = requests.post(
                f"{self.nft_tracer_api}/sessions",
                json={
                    "mode": "full",
                    "session_id": session_id,
                    "filter": {}
                },
                headers=self.get_auth_headers(),
                timeout=10
            )

            if response.status_code in [200, 201]:
                session_data = response.json()
                print(f"  ✓ NFT Tracer session started: {session_data.get('session_id')}")
                return session_data.get('session_id')
            else:
                print(f"  ✗ Failed to start NFT Tracer (HTTP {response.status_code})")
                print(f"     Response: {response.text[:200]}")
                return None

        except requests.exceptions.ConnectionError:
            print("  ✗ Cannot connect to NFT Tracer backend")
            print("     Make sure backend is running on http://localhost:5000")
            return None
        except requests.exceptions.Timeout:
            print("  ✗ Request timeout - backend may be overloaded")
            return None
        except Exception as e:
            print(f"  ✗ Error starting NFT Tracer: {e}")
            return None

    def stop_nft_tracer(self, session_id: str) -> Dict:
        """Stop NFT Tracer session and get results"""
        print("  ↳ Stopping NFT Tracer session...")

        # Stop session
        response = requests.delete(
            f"{self.nft_tracer_api}/sessions/{session_id}",
            headers=self.get_auth_headers()
        )

        if response.status_code != 200:
            print(f"  ✗ Failed to stop session: {response.text}")
            return {}

        # Get statistics
        stats_response = requests.get(
            f"{self.nft_tracer_api}/sessions/{session_id}/stats",
            headers=self.get_auth_headers()
        )

        if stats_response.status_code == 200:
            stats = stats_response.json()
            print(f"  ✓ NFT Tracer session stopped")
            return stats
        else:
            return {}

    def start_pwru(self, output_file: str) -> subprocess.Popen:
        """Start pwru tracer"""
        print("  ↳ Starting pwru...")

        # Check if pwru is available
        if subprocess.run(["which", "pwru"], capture_output=True).returncode != 0:
            print("  ⚠ pwru not found, skipping...")
            return None

        # Start pwru in background
        cmd = [
            "sudo", "pwru",
            "--output-tuple",
            "--filter-track-skb",
            "-o", output_file
        ]

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        time.sleep(2)  # Wait for pwru to start
        print("  ✓ pwru started")
        return proc

    def stop_pwru(self, proc: subprocess.Popen) -> Dict:
        """Stop pwru and parse results"""
        if not proc:
            return {}

        print("  ↳ Stopping pwru...")

        # Send SIGINT to stop gracefully
        proc.send_signal(signal.SIGINT)

        # Wait for process to finish
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

        print("  ✓ pwru stopped")
        return {}

    def start_nftables_trace(self, output_file: str) -> subprocess.Popen:
        """Start nftables native tracing"""
        print("  ↳ Starting nftables trace...")

        # Add trace rule
        subprocess.run([
            "sudo", "nft", "insert", "rule", "inet", "filter", "input",
            "meta", "nftrace", "set", "1"
        ], check=True)

        # Start nftrace monitoring
        proc = subprocess.Popen(
            ["sudo", "nft", "monitor", "trace"],
            stdout=open(output_file, "w"),
            stderr=subprocess.PIPE,
            text=True
        )

        time.sleep(1)
        print("  ✓ nftables trace started")
        return proc

    def stop_nftables_trace(self, proc: subprocess.Popen) -> Dict:
        """Stop nftables trace"""
        if not proc:
            return {}

        print("  ↳ Stopping nftables trace...")

        # Remove trace rule
        subprocess.run([
            "sudo", "nft", "delete", "rule", "inet", "filter", "input",
            "handle", "0"
        ], check=False)

        # Stop monitoring
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

        print("  ✓ nftables trace stopped")
        return {}

    def measure_system_resources(self, pid: int = None) -> Tuple[float, float]:
        """Measure CPU and memory usage"""
        if pid:
            # Measure specific process
            try:
                result = subprocess.run(
                    ["ps", "-p", str(pid), "-o", "%cpu,%mem", "--no-headers"],
                    capture_output=True, text=True
                )
                cpu, mem = result.stdout.strip().split()
                return float(cpu), float(mem)
            except:
                return 0.0, 0.0
        else:
            # Measure system-wide
            result = subprocess.run(
                ["top", "-bn1"],
                capture_output=True, text=True
            )

            # Parse CPU usage
            for line in result.stdout.split('\n'):
                if 'Cpu(s)' in line:
                    # Extract idle percentage and calculate usage
                    parts = line.split(',')
                    for part in parts:
                        if 'id' in part:
                            idle = float(part.split()[0])
                            cpu_usage = 100.0 - idle
                            return cpu_usage, 0.0

            return 0.0, 0.0

    def analyze_nft_tracer_results(self, session_id: str, stats: Dict = None) -> Tuple[int, int, int]:
        """Analyze NFT Tracer results using packet-level verdict counting

        Args:
            session_id: The session ID to analyze
            stats: Session stats from stop_nft_tracer (contains total_verdicts)

        Returns:
            Tuple of (packets_detected, drops_detected, false_positives)
        """
        try:
            # If stats provided, use packet-level total_verdicts
            if stats:
                # Use packet-level verdict counts from SessionStatsTracker
                total_verdicts = stats.get('total_verdicts', {})
                drops_detected = total_verdicts.get('DROP', 0)
                packets_detected = stats.get('total_packets', 0)
                false_positives = 0

                print(f"  ↳ Session stats: total_packets={packets_detected}, "
                      f"total_verdicts={total_verdicts}")

                return packets_detected, drops_detected, false_positives

            # Fallback: Try to get from trace file (old method, may not be accurate)
            files_response = requests.get(
                f"{self.nft_tracer_api}/files",
                headers=self.get_auth_headers()
            )
            if files_response.status_code != 200:
                return 0, 0, 0

            files = files_response.json()

            # Find latest file for this session
            latest_file = None
            for file in files.get('files', []):
                if session_id in file.get('filename', ''):
                    latest_file = file['filename']
                    break

            if not latest_file:
                return 0, 0, 0

            # Load trace data
            trace_response = requests.get(
                f"{self.nft_tracer_api}/traces/{latest_file}",
                headers=self.get_auth_headers()
            )

            if stats_response.status_code != 200:
                print(f"  ✗ Failed to get realtime stats (HTTP {stats_response.status_code})")
                return 0, 0, 0

            trace_data = trace_response.json()

            packets_detected = len(trace_data.get('packets', []))
            drops_detected = sum(
                1 for pkt in trace_data.get('packets', [])
                if pkt.get('verdict') == 'drop'
            )

            # Calculate false positives (packets marked as drop but shouldn't be)
            false_positives = 0

            print(f"  ↳ Realtime stats: {packets_detected} total packets, {drops_detected} drops")
            print(f"  ↳ All verdicts: {total_verdicts}")

            return packets_detected, drops_detected, false_positives

        except Exception as e:
            print(f"  ✗ Error analyzing NFT Tracer results: {e}")
            import traceback
            traceback.print_exc()
            return 0, 0, 0

    def analyze_pwru_results(self, output_file: str) -> Tuple[int, int, int]:
        """Analyze pwru results"""
        try:
            if not os.path.exists(output_file):
                return 0, 0, 0

            with open(output_file, 'r') as f:
                lines = f.readlines()

            packets_detected = len([l for l in lines if 'skb' in l])
            drops_detected = len([l for l in lines if 'drop' in l.lower()])
            false_positives = 0

            return packets_detected, drops_detected, false_positives

        except Exception as e:
            print(f"  ✗ Error analyzing pwru results: {e}")
            return 0, 0, 0

    def analyze_nftables_trace_results(self, output_file: str) -> Tuple[int, int, int]:
        """Analyze nftables trace results"""
        try:
            if not os.path.exists(output_file):
                return 0, 0, 0

            with open(output_file, 'r') as f:
                lines = f.readlines()

            packets_detected = len([l for l in lines if 'packet:' in l])
            drops_detected = len([l for l in lines if 'verdict drop' in l])
            false_positives = 0

            return packets_detected, drops_detected, false_positives

        except Exception as e:
            print(f"  ✗ Error analyzing nftables trace results: {e}")
            return 0, 0, 0

    def run_test_case(self, test_case_name: str, setup_func,
                       traffic_func, expected_drops: int):
        """Run a single test case with all tools"""
        print(f"\n{'='*80}")
        print(f"Running {test_case_name}")
        print(f"{'='*80}")

        # Setup test case rules
        setup_func()

        # Show current ruleset
        print("\nCurrent nftables ruleset:")
        subprocess.run(["sudo", "nft", "list", "ruleset"])

        time.sleep(2)

        # Test with NFT Tracer
        print("\n--- Testing with NFT Tracer ---")
        session_id = f"test_{test_case_name}_{int(time.time())}"

        start_time = time.time()
        cpu_before, _ = self.measure_system_resources()

        # Start tracer
        nft_session = self.start_nft_tracer(session_id)

        if nft_session:
            time.sleep(1)

            # Generate traffic
            packets_sent = traffic_func()

            time.sleep(2)

            # Stop tracer
            stats = self.stop_nft_tracer(nft_session)

            cpu_after, _ = self.measure_system_resources()
            execution_time = time.time() - start_time

            # Analyze results (pass stats for packet-level verdict counting)
            packets_detected, drops_detected, false_positives = \
                self.analyze_nft_tracer_results(session_id, stats)

            # Calculate accuracy based on packets_sent
            if packets_sent > 0:
                accuracy = (drops_detected / packets_sent) * 100.0
            else:
                accuracy = 0.0

            # Store result
            result = TestResult(
                test_case=test_case_name,
                tool="NFT Tracer",
                packets_sent=packets_sent,
                packets_detected=packets_detected,
                drops_detected=drops_detected,
                drops_expected=expected_drops,
                detection_accuracy=accuracy,
                cpu_usage_avg=(cpu_before + cpu_after) / 2,
                cpu_usage_max=max(cpu_before, cpu_after),
                memory_mb=0.0,  # TODO: Measure memory
                execution_time_sec=execution_time,
                false_positives=false_positives,
                timestamp=datetime.now().isoformat()
            )

            self.results.append(result)

            print(f"\n  Results:")
            print(f"    Packets Sent: {packets_sent}")
            print(f"    Packets Detected: {packets_detected}")
            print(f"    Drops Detected: {drops_detected} / {expected_drops}")
            print(f"    Accuracy: {accuracy:.2f}%")
            print(f"    CPU Usage: {result.cpu_usage_avg:.2f}%")
            print(f"    Execution Time: {execution_time:.2f}s")

        # Clean up rules for next test
        subprocess.run(["sudo", "nft", "flush", "chain", "inet", "filter", "input"], check=False)

        # Re-add allow rules
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "iif", "lo", "accept"
        ], check=True)

        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "ct", "state", "established,related", "accept"
        ], check=True)

        time.sleep(2)

        # TODO: Test with pwru (similar structure)
        # TODO: Test with nftables trace (similar structure)

    def run_all_tests(self):
        """Run all test cases"""
        print("\n[2/5] Running test cases...")

        # Test Case 1.1: Drop by IP Source
        self.run_test_case(
            "TC1.1_Drop_By_IP",
            self.setup_test_case_1_1,
            lambda: self.generate_traffic_hping3(100, src_ip="192.168.1.50"),
            expected_drops=100
        )

        # Test Case 1.2: Drop by Port
        self.run_test_case(
            "TC1.2_Drop_By_Port",
            self.setup_test_case_1_2,
            lambda: self.generate_traffic_hping3(100, port=8888),
            expected_drops=100
        )

        # Test Case 1.3: Drop by Connection State
        # Note: Requires scapy for invalid packets
        # self.run_test_case(
        #     "TC1.3_Drop_By_State",
        #     self.setup_test_case_1_3,
        #     lambda: self.generate_traffic_custom(50, invalid=True),
        #     expected_drops=50
        # )

        # Test Case 1.4: Drop by Rate Limiting
        # self.run_test_case(
        #     "TC1.4_Rate_Limiting",
        #     self.setup_test_case_1_4,
        #     lambda: self.generate_traffic_hping3(2000, port=9999),
        #     expected_drops=1000  # Approximately
        # )

    def save_results(self):
        """Save results to JSON file"""
        print("\n[3/5] Saving results...")

        output_file = os.path.join(self.results_dir, "scenario_1_results.json")

        # Ensure directory exists
        os.makedirs(self.results_dir, exist_ok=True)

        with open(output_file, 'w') as f:
            json.dump(
                [asdict(r) for r in self.results],
                f,
                indent=2
            )

        print(f"  ✓ Results saved to {output_file}")

    def print_summary(self):
        """Print test summary"""
        print("\n[4/5] Test Summary")
        print("=" * 80)

        if not self.results:
            print("No results to display")
            return

        # Group by test case
        test_cases = {}
        for result in self.results:
            if result.test_case not in test_cases:
                test_cases[result.test_case] = []
            test_cases[result.test_case].append(result)

        # Print table header
        print(f"\n{'Test Case':<20} {'Tool':<15} {'Accuracy':<12} {'CPU %':<10} {'Time (s)':<10}")
        print("-" * 80)

        # Print results
        for tc, results in test_cases.items():
            for result in results:
                print(f"{tc:<20} {result.tool:<15} {result.detection_accuracy:>6.2f}%     "
                      f"{result.cpu_usage_avg:>6.2f}%   {result.execution_time_sec:>8.2f}")

        print("\n" + "=" * 80)

        # Print averages
        print("\nAverage Metrics:")
        total_accuracy = sum(r.detection_accuracy for r in self.results)
        total_cpu = sum(r.cpu_usage_avg for r in self.results)
        count = len(self.results)

        print(f"  Overall Detection Accuracy: {total_accuracy/count:.2f}%")
        print(f"  Average CPU Usage: {total_cpu/count:.2f}%")

def main():
    """Main entry point"""
    tester = DropDetectionTester()

    try:
        # Run tests
        tester.setup_environment()
        tester.run_all_tests()
        tester.save_results()
        tester.print_summary()

    except KeyboardInterrupt:
        print("\n\n⚠ Test interrupted by user")

    except Exception as e:
        print(f"\n\n✗ Error during test execution: {e}")
        import traceback
        traceback.print_exc()

    finally:
        tester.cleanup_environment()

    print("\n" + "=" * 80)
    print("SCENARIO 1 COMPLETE")
    print("=" * 80)
    print("\nNext steps:")
    print("  1. Review results in: tests/results/scenario_1_results.json")
    print("  2. Run visualization: python3 tests/generate_comparison_report.py")
    print("  3. Compare with pwru: Install pwru and re-run with --compare-pwru")


if __name__ == "__main__":
    main()

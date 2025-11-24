#!/usr/bin/env python3
"""
Kịch Bản 2: Phân Tích Performance Impact của Firewall Rules
===========================================================

Mục tiêu: Đo lường impact của tracing tools trên throughput và latency
với các ruleset có độ phức tạp khác nhau

Author: NFT Tracer Development Team
Date: 2025-11-24
"""

import os
import sys
import time
import json
import subprocess
import requests
import psutil
from datetime import datetime
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
from collections import defaultdict

@dataclass
class PerformanceResult:
    """Performance test result"""
    test_name: str
    ruleset_size: int
    tool: str
    throughput_mbps: float
    throughput_loss_percent: float
    latency_p50_us: float
    latency_p99_us: float
    latency_max_us: float
    packet_loss_percent: float
    cpu_usage_percent: float
    memory_mb: float
    context_switches_per_sec: int
    duration_sec: float
    timestamp: str

class PerformanceImpactTester:
    """Performance impact testing orchestrator"""

    def __init__(self):
        self.results: List[PerformanceResult] = []
        self.nft_tracer_api = "http://localhost:5000/api"
        self.iperf_server = "127.0.0.1"  # Local testing
        self.iperf_port = 5201
        self.baseline_throughput = 0.0
        self.baseline_latency = 0.0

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
        try:
            response = requests.post(
                f"{self.nft_tracer_api}/auth/login",
                json={"username": self.username, "password": self.password},
                timeout=5
            )
            if response.status_code == 200:
                self.access_token = response.json().get('access_token')
                return True
            return False
        except:
            return False

    def get_auth_headers(self):
        """Get authorization headers"""
        if self.access_token:
            return {"Authorization": f"Bearer {self.access_token}"}
        return {}

    def setup_environment(self):
        """Setup test environment"""
        print("=" * 80)
        print("SCENARIO 2: FIREWALL RULE PERFORMANCE IMPACT ANALYSIS")
        print("=" * 80)
        print("\n[1/6] Setting up test environment...")

        print("\n  Note: High-throughput tests may show 'Possibly lost X samples'")
        print("  This is expected under load and is part of performance measurement.")
        print("\n  Memory Usage: Tests will consume 2-5 GB RAM due to eBPF data.")
        print("  If memory grows too high, restart backend between test runs.\n")

        # Login first
        print("  ↳ Logging in to NFT Tracer...")
        if not self.login():
            print("  ⚠ Could not login - NFT Tracer tests may fail")

        # Flush existing rules
        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=False)

        # Start iperf3 server in background
        print("  ↳ Starting iperf3 server...")
        try:
            subprocess.Popen(
                ["iperf3", "-s", "-p", str(self.iperf_port), "-D"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            time.sleep(2)
            print("  ✓ iperf3 server started")
        except FileNotFoundError:
            print("  ✗ iperf3 not found. Please install: sudo apt-get install iperf3")
            sys.exit(1)

        print("  ✓ Environment setup complete\n")

    def cleanup_environment(self):
        """Cleanup test environment"""
        print("\n[6/6] Cleaning up...")

        # Stop iperf3 server
        subprocess.run(["pkill", "-9", "iperf3"], check=False)

        # Flush rules
        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=False)

        print("  ✓ Cleanup complete\n")

    def create_baseline_ruleset(self):
        """Create baseline (no rules)"""
        print("\n[Ruleset: Baseline] No firewall rules")

        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=True)

        print("  ✓ Baseline: 0 rules")
        return 0

    def create_simple_ruleset(self) -> int:
        """Create simple ruleset (10 rules)"""
        print("\n[Ruleset: Simple] 10 basic rules")

        # Create table and chain
        subprocess.run(["sudo", "nft", "add", "table", "inet", "filter"], check=True)
        subprocess.run([
            "sudo", "nft", "add", "chain", "inet", "filter", "input",
            "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"
        ], check=True)

        rules = [
            "iif lo accept",
            "ct state established,related accept",
            "ct state invalid drop",
            "tcp dport 22 accept",
            "tcp dport 80 accept",
            "tcp dport 443 accept",
            "udp dport 53 accept",
            "icmp type echo-request accept",
            "ip6 nexthdr icmpv6 icmpv6 type echo-request accept",
            "counter drop"
        ]

        for i, rule in enumerate(rules, 1):
            subprocess.run(
                ["sudo", "nft", "add", "rule", "inet", "filter", "input"] + rule.split(),
                check=True
            )

        print(f"  ✓ Simple ruleset: {len(rules)} rules")
        return len(rules)

    def create_complex_ruleset(self) -> int:
        """Create complex ruleset (100 rules)"""
        print("\n[Ruleset: Complex] 100 rules with sets and maps")

        # Create table and chains
        subprocess.run(["sudo", "nft", "add", "table", "inet", "filter"], check=True)
        subprocess.run([
            "sudo", "nft", "add", "chain", "inet", "filter", "input",
            "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"
        ], check=True)

        # Basic rules
        base_rules = [
            "iif lo accept",
            "ct state established,related accept",
            "ct state invalid drop",
        ]

        for rule in base_rules:
            subprocess.run(
                ["sudo", "nft", "add", "rule", "inet", "filter", "input"] + rule.split(),
                check=True
            )

        rule_count = len(base_rules)

        # Add port-based rules (TCP)
        for port in range(8000, 8050):
            subprocess.run([
                "sudo", "nft", "add", "rule", "inet", "filter", "input",
                "tcp", "dport", str(port), "counter", "accept"
            ], check=True)
            rule_count += 1

        # Add port-based rules (UDP)
        for port in range(9000, 9025):
            subprocess.run([
                "sudo", "nft", "add", "rule", "inet", "filter", "input",
                "udp", "dport", str(port), "counter", "accept"
            ], check=True)
            rule_count += 1

        # Add IP-based rules
        for i in range(20):
            ip = f"10.0.{i}.0/24"
            subprocess.run([
                "sudo", "nft", "add", "rule", "inet", "filter", "input",
                "ip", "saddr", ip, "counter", "accept"
            ], check=True)
            rule_count += 1

        # Drop rule
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "counter", "drop"
        ], check=True)
        rule_count += 1

        print(f"  ✓ Complex ruleset: {rule_count} rules")
        return rule_count

    def create_enterprise_ruleset(self) -> int:
        """Create enterprise-scale ruleset (500+ rules)"""
        print("\n[Ruleset: Enterprise] 500+ rules")

        # Create table and chains
        subprocess.run(["sudo", "nft", "add", "table", "inet", "filter"], check=True)

        chains = ["input", "forward", "output"]
        for chain in chains:
            subprocess.run([
                "sudo", "nft", "add", "chain", "inet", "filter", chain,
                "{", "type", "filter", "hook", chain, "priority", "0", ";", "}"
            ], check=True)

        rule_count = 0

        # Input chain rules (200 rules)
        for port in range(7000, 7200):
            subprocess.run([
                "sudo", "nft", "add", "rule", "inet", "filter", "input",
                "tcp", "dport", str(port), "counter", "accept"
            ], check=True)
            rule_count += 1

        # Forward chain rules (200 rules)
        for i in range(200):
            src_net = f"192.168.{i % 256}.0/24"
            subprocess.run([
                "sudo", "nft", "add", "rule", "inet", "filter", "forward",
                "ip", "saddr", src_net, "counter", "accept"
            ], check=True)
            rule_count += 1

        # Output chain rules (100 rules)
        for port in range(6000, 6100):
            subprocess.run([
                "sudo", "nft", "add", "rule", "inet", "filter", "output",
                "tcp", "sport", str(port), "counter", "accept"
            ], check=True)
            rule_count += 1

        print(f"  ✓ Enterprise ruleset: {rule_count} rules")
        return rule_count

    def measure_throughput_iperf3(self, duration: int = 10, bandwidth: str = "100M") -> Tuple[float, float]:
        """Measure throughput using iperf3"""
        print(f"  ↳ Running iperf3 throughput test ({duration}s, max {bandwidth})...")

        # Use bandwidth limiting to reduce event load
        result = subprocess.run(
            ["iperf3", "-c", self.iperf_server, "-p", str(self.iperf_port),
             "-t", str(duration), "-b", bandwidth, "-J"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            print(f"  ✗ iperf3 failed: {result.stderr}")
            return 0.0, 0.0

        try:
            data = json.loads(result.stdout)
            throughput_bps = data['end']['sum_sent']['bits_per_second']
            throughput_mbps = throughput_bps / 1_000_000

            # Get packet loss if available
            lost_packets = data['end']['sum_sent'].get('lost_packets', 0)
            total_packets = data['end']['sum_sent'].get('packets', 1)
            loss_percent = (lost_packets / total_packets) * 100 if total_packets > 0 else 0.0

            print(f"  ✓ Throughput: {throughput_mbps:.2f} Mbps, Loss: {loss_percent:.2f}%")
            return throughput_mbps, loss_percent

        except (json.JSONDecodeError, KeyError) as e:
            print(f"  ✗ Failed to parse iperf3 output: {e}")
            return 0.0, 0.0

    def measure_latency_sockperf(self, duration: int = 30) -> Tuple[float, float, float]:
        """Measure latency using sockperf (if available)"""
        print(f"  ↳ Running latency test ({duration}s)...")

        # Check if sockperf is available
        if subprocess.run(["which", "sockperf"], capture_output=True).returncode != 0:
            print("  ⚠ sockperf not available, using ping instead...")
            return self.measure_latency_ping()

        # Start sockperf server
        server_proc = subprocess.Popen(
            ["sockperf", "server", "-i", self.iperf_server],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        time.sleep(2)

        # Run client
        result = subprocess.run(
            ["sockperf", "ping-pong", "-i", self.iperf_server, "-t", str(duration)],
            capture_output=True,
            text=True
        )

        # Stop server
        server_proc.terminate()

        if result.returncode != 0:
            print(f"  ⚠ sockperf failed, using ping...")
            return self.measure_latency_ping()

        # Parse output
        # Format: "Summary: ... percentile 50.000% =   XX.XXX usec ..."
        p50, p99, max_lat = 0.0, 0.0, 0.0

        for line in result.stdout.split('\n'):
            if 'percentile 50' in line:
                p50 = float(line.split('=')[1].split()[0])
            elif 'percentile 99' in line:
                p99 = float(line.split('=')[1].split()[0])
            elif 'max' in line.lower():
                try:
                    max_lat = float(line.split('=')[1].split()[0])
                except:
                    pass

        print(f"  ✓ Latency - P50: {p50:.2f}μs, P99: {p99:.2f}μs, Max: {max_lat:.2f}μs")
        return p50, p99, max_lat

    def measure_latency_ping(self) -> Tuple[float, float, float]:
        """Measure latency using ping as fallback"""
        result = subprocess.run(
            ["ping", "-c", "100", "-i", "0.01", self.iperf_server],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            return 0.0, 0.0, 0.0

        # Parse ping output
        # Format: "rtt min/avg/max/mdev = 0.024/0.034/0.089/0.011 ms"
        for line in result.stdout.split('\n'):
            if 'rtt min/avg/max' in line:
                values = line.split('=')[1].strip().split('/')
                min_ms = float(values[0])
                avg_ms = float(values[1])
                max_ms = float(values[2])

                # Convert to microseconds and estimate percentiles
                p50_us = avg_ms * 1000
                p99_us = (avg_ms + (max_ms - min_ms) * 0.9) * 1000
                max_us = max_ms * 1000

                print(f"  ✓ Latency (ping) - Avg: {p50_us:.2f}μs, Est P99: {p99_us:.2f}μs, Max: {max_us:.2f}μs")
                return p50_us, p99_us, max_us

        return 0.0, 0.0, 0.0

    def measure_system_resources(self) -> Tuple[float, float, int]:
        """Measure CPU, memory, and context switches"""
        cpu_percent = psutil.cpu_percent(interval=1)
        memory_info = psutil.virtual_memory()
        memory_mb = (memory_info.total - memory_info.available) / (1024 * 1024)

        # Get context switches
        ctx_switches = psutil.cpu_stats().ctx_switches

        return cpu_percent, memory_mb, ctx_switches

    def start_nft_tracer(self, session_id: str) -> str:
        """Start NFT Tracer session"""
        print("  ↳ Starting NFT Tracer...")

        try:
            response = requests.post(
                f"{self.nft_tracer_api}/sessions",
                json={
                    "mode": "full",
                    "session_id": session_id,
                    "filter": {}
                },
                headers=self.get_auth_headers(),
                timeout=5
            )

            if response.status_code in [200, 201]:
                session_data = response.json()
                print("  ✓ NFT Tracer started")
                return session_data.get('session_id')
        except Exception as e:
            print(f"  ⚠ NFT Tracer not available: {e}")

        return None

    def stop_nft_tracer(self, session_id: str):
        """Stop NFT Tracer session"""
        if not session_id:
            return

        try:
            requests.delete(
                f"{self.nft_tracer_api}/sessions/{session_id}",
                headers=self.get_auth_headers(),
                timeout=5
            )
            print("  ✓ NFT Tracer stopped")
        except:
            pass

    def run_performance_test(self, test_name: str, ruleset_size: int,
                              tool: str, tracer_session: str = None) -> PerformanceResult:
        """Run a single performance test"""
        print(f"\n  Testing with: {tool}")

        start_time = time.time()

        # Measure system resources before
        cpu_before, mem_before, ctx_before = self.measure_system_resources()

        # Run throughput test (reduced duration and bandwidth to avoid eBPF buffer overflow)
        throughput_mbps, packet_loss = self.measure_throughput_iperf3(duration=10, bandwidth="100M")

        # Run latency test
        latency_p50, latency_p99, latency_max = self.measure_latency_sockperf(duration=5)

        # Measure system resources after
        cpu_after, mem_after, ctx_after = self.measure_system_resources()

        duration = time.time() - start_time

        # Calculate averages
        cpu_avg = (cpu_before + cpu_after) / 2
        mem_avg = (mem_before + mem_after) / 2
        ctx_per_sec = (ctx_after - ctx_before) / duration

        # Calculate throughput loss
        if self.baseline_throughput > 0:
            throughput_loss = ((self.baseline_throughput - throughput_mbps) /
                               self.baseline_throughput) * 100
        else:
            throughput_loss = 0.0

        result = PerformanceResult(
            test_name=test_name,
            ruleset_size=ruleset_size,
            tool=tool,
            throughput_mbps=throughput_mbps,
            throughput_loss_percent=throughput_loss,
            latency_p50_us=latency_p50,
            latency_p99_us=latency_p99,
            latency_max_us=latency_max,
            packet_loss_percent=packet_loss,
            cpu_usage_percent=cpu_avg,
            memory_mb=mem_avg,
            context_switches_per_sec=int(ctx_per_sec),
            duration_sec=duration,
            timestamp=datetime.now().isoformat()
        )

        self.results.append(result)
        return result

    def cleanup_session_data(self):
        """Force cleanup of session data and memory"""
        import gc

        # Force garbage collection
        gc.collect()

        # Try to cleanup old sessions via API
        try:
            response = requests.get(
                f"{self.nft_tracer_api}/sessions",
                headers=self.get_auth_headers(),
                timeout=5
            )
            if response.status_code == 200:
                sessions = response.json()
                # Stop any running sessions
                for session in sessions:
                    session_id = session.get('session_id')
                    if session_id:
                        try:
                            requests.delete(
                                f"{self.nft_tracer_api}/sessions/{session_id}",
                                headers=self.get_auth_headers(),
                                timeout=5
                            )
                        except:
                            pass
        except:
            pass

        # Sleep to allow cleanup
        time.sleep(2)

    def test_ruleset_configuration(self, config_name: str, ruleset_func):
        """Test a specific ruleset configuration with different tools"""
        print(f"\n{'='*80}")
        print(f"Testing: {config_name}")
        print(f"{'='*80}")

        # Cleanup before starting
        self.cleanup_session_data()

        # Create ruleset
        ruleset_size = ruleset_func()

        time.sleep(2)

        # Test 1: No tracing (baseline for this ruleset)
        print(f"\n--- Test 1: No Tracing ---")
        result = self.run_performance_test(
            test_name=config_name,
            ruleset_size=ruleset_size,
            tool="No Tracing"
        )

        time.sleep(5)

        # Test 2: With NFT Tracer
        print(f"\n--- Test 2: NFT Tracer ---")
        session_id = f"perf_{config_name}_{int(time.time())}"
        nft_session = self.start_nft_tracer(session_id)

        time.sleep(2)

        result = self.run_performance_test(
            test_name=config_name,
            ruleset_size=ruleset_size,
            tool="NFT Tracer",
            tracer_session=nft_session
        )

        self.stop_nft_tracer(nft_session)

        # Force cleanup after test
        print("  ↳ Cleaning up...")
        self.cleanup_session_data()

        time.sleep(5)

        # TODO: Test 3: With pwru (if available)
        # TODO: Test 4: With nftables trace

    def run_all_tests(self):
        """Run all performance tests"""
        print("\n[2/6] Running baseline measurement...")

        # Baseline (no rules, no tracing)
        self.create_baseline_ruleset()
        time.sleep(2)

        print("\n--- Baseline Measurement ---")
        baseline_result = self.run_performance_test(
            test_name="Baseline",
            ruleset_size=0,
            tool="No Tracing"
        )

        # Store baseline values
        self.baseline_throughput = baseline_result.throughput_mbps
        self.baseline_latency = baseline_result.latency_p50_us

        print(f"\n  Baseline Throughput: {self.baseline_throughput:.2f} Mbps")
        print(f"  Baseline Latency: {self.baseline_latency:.2f} μs")

        time.sleep(5)

        # Test different ruleset configurations
        print("\n[3/6] Testing ruleset configurations...")

        configs = [
            ("Simple Ruleset (10 rules)", self.create_simple_ruleset),
            ("Complex Ruleset (100 rules)", self.create_complex_ruleset),
            # ("Enterprise Ruleset (500+ rules)", self.create_enterprise_ruleset),
        ]

        for config_name, config_func in configs:
            self.test_ruleset_configuration(config_name, config_func)
            time.sleep(10)

    def save_results(self):
        """Save results to JSON"""
        print("\n[4/6] Saving results...")

        output_file = os.path.join(self.results_dir, "scenario_2_results.json")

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
        print("\n[5/6] Test Summary")
        print("=" * 80)

        if not self.results:
            print("No results to display")
            return

        # Group by ruleset
        by_ruleset = defaultdict(list)
        for result in self.results:
            by_ruleset[result.test_name].append(result)

        # Print table
        print(f"\n{'Configuration':<25} {'Tool':<15} {'Throughput':<12} {'Loss%':<8} "
              f"{'P99 Latency':<12} {'CPU%':<8}")
        print("-" * 95)

        for config, results in by_ruleset.items():
            for i, result in enumerate(results):
                config_name = config if i == 0 else ""
                print(f"{config_name:<25} {result.tool:<15} "
                      f"{result.throughput_mbps:>7.2f} Mbps  {result.throughput_loss_percent:>5.2f}%  "
                      f"{result.latency_p99_us:>8.2f} μs  {result.cpu_usage_percent:>5.2f}%")

        print("\n" + "=" * 80)

        # Calculate impact
        print("\nNFT Tracer Performance Impact:")
        nft_results = [r for r in self.results if r.tool == "NFT Tracer"]
        if nft_results:
            avg_throughput_loss = sum(r.throughput_loss_percent for r in nft_results) / len(nft_results)
            avg_cpu = sum(r.cpu_usage_percent for r in nft_results) / len(nft_results)

            print(f"  Average Throughput Loss: {avg_throughput_loss:.2f}%")
            print(f"  Average CPU Usage: {avg_cpu:.2f}%")
            print(f"  Overhead Assessment: ", end="")

            if avg_throughput_loss < 5:
                print("✓ Excellent (<5%)")
            elif avg_throughput_loss < 10:
                print("✓ Good (<10%)")
            elif avg_throughput_loss < 20:
                print("⚠ Moderate (10-20%)")
            else:
                print("✗ High (>20%)")

def main():
    """Main entry point"""
    tester = PerformanceImpactTester()

    try:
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
    print("SCENARIO 2 COMPLETE")
    print("=" * 80)
    print("\nNext steps:")
    print("  1. Review results in: tests/results/scenario_2_results.json")
    print("  2. Run visualization: python3 tests/generate_comparison_report.py")

if __name__ == "__main__":
    main()

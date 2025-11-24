#!/usr/bin/env python3
"""
Kịch Bản 3: Real-time Monitoring Performance Under Load
========================================================

Mục tiêu: Đánh giá khả năng real-time monitoring của NFT Tracer
khi system chịu high traffic load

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
import socketio
import threading
from datetime import datetime
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict
from collections import deque

@dataclass
class RealtimeMetrics:
    """Real-time performance metrics"""
    test_name: str
    load_level: str
    target_pps: int
    actual_pps: int
    capture_rate_percent: float
    websocket_latency_ms: float
    ui_fps: int
    alert_trigger_latency_ms: float
    memory_mb: float
    memory_growth_mb_per_min: float
    cpu_usage_percent: float
    event_processing_rate: int
    packet_loss_percent: float
    duration_sec: float
    timestamp: str

class RealtimePerformanceTester:
    """Real-time performance testing orchestrator"""

    def __init__(self):
        self.results: List[RealtimeMetrics] = []
        self.nft_tracer_api = "http://localhost:5000/api"
        self.nft_tracer_ws = "http://localhost:5000"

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

        # WebSocket client
        self.sio = socketio.Client()
        self.websocket_latencies = deque(maxlen=1000)
        self.events_received = 0
        self.last_event_time = None

        # Memory tracking
        self.memory_samples = []
        self.start_memory = 0

        # Setup WebSocket handlers
        self.setup_websocket_handlers()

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

    def setup_websocket_handlers(self):
        """Setup WebSocket event handlers"""

        @self.sio.on('packet_event')
        def on_packet_event(data):
            """Handle packet events"""
            self.events_received += 1
            current_time = time.time()

            if self.last_event_time:
                latency_ms = (current_time - self.last_event_time) * 1000
                self.websocket_latencies.append(latency_ms)

            self.last_event_time = current_time

        @self.sio.on('stats_update')
        def on_stats_update(data):
            """Handle stats updates"""
            pass

        @self.sio.on('alert')
        def on_alert(data):
            """Handle alerts"""
            pass

    def setup_environment(self):
        """Setup test environment"""
        print("=" * 80)
        print("SCENARIO 3: REAL-TIME MONITORING PERFORMANCE UNDER LOAD")
        print("=" * 80)
        print("\n[1/5] Setting up test environment...")

        # Login first
        print("  ↳ Logging in to NFT Tracer...")
        if not self.login():
            print("  ⚠ Could not login - NFT Tracer tests may fail")

        # Flush existing rules
        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=False)

        # Create basic filtering rules
        print("  ↳ Creating test firewall rules...")
        subprocess.run(["sudo", "nft", "add", "table", "inet", "filter"], check=True)
        subprocess.run([
            "sudo", "nft", "add", "chain", "inet", "filter", "input",
            "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"
        ], check=True)

        # Add some rules for testing
        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "iif", "lo", "accept"
        ], check=True)

        subprocess.run([
            "sudo", "nft", "add", "rule", "inet", "filter", "input",
            "ct", "state", "established,related", "accept"
        ], check=True)

        # Connect to WebSocket
        try:
            print("  ↳ Connecting to NFT Tracer WebSocket...")
            self.sio.connect(self.nft_tracer_ws)
            print("  ✓ WebSocket connected")
        except Exception as e:
            print(f"  ⚠ Could not connect to WebSocket: {e}")

        print("  ✓ Environment setup complete\n")

    def cleanup_environment(self):
        """Cleanup test environment"""
        print("\n[5/5] Cleaning up...")

        # Disconnect WebSocket
        if self.sio.connected:
            self.sio.disconnect()

        # Stop traffic generators
        subprocess.run(["sudo", "pkill", "-9", "hping3"], check=False)

        # Flush rules
        subprocess.run(["sudo", "nft", "flush", "ruleset"], check=False)

        print("  ✓ Cleanup complete\n")

    def start_nft_tracer_realtime(self, session_id: str) -> str:
        """Start NFT Tracer in real-time mode"""
        print("  ↳ Starting NFT Tracer (real-time mode)...")

        try:
            # Start session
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

            if response.status_code not in [200, 201]:
                print(f"  ✗ Failed to start session: {response.text}")
                return None

            session_data = response.json()
            session_id = session_data.get('session_id')

            # Enable real-time monitoring
            rt_response = requests.post(
                f"{self.nft_tracer_api}/realtime/enable",
                json={"session_id": session_id},
                headers=self.get_auth_headers(),
                timeout=5
            )

            if rt_response.status_code in [200, 201]:
                print("  ✓ NFT Tracer real-time mode enabled")
                return session_id
            else:
                print(f"  ⚠ Could not enable real-time mode: {rt_response.text}")
                return session_id

        except Exception as e:
            print(f"  ✗ Error starting NFT Tracer: {e}")
            return None

    def stop_nft_tracer(self, session_id: str):
        """Stop NFT Tracer session"""
        if not session_id:
            return

        try:
            # Disable real-time
            requests.post(
                f"{self.nft_tracer_api}/realtime/disable",
                headers=self.get_auth_headers(),
                timeout=5
            )

            # Stop session
            requests.delete(
                f"{self.nft_tracer_api}/sessions/{session_id}",
                headers=self.get_auth_headers(),
                timeout=5
            )

            print("  ✓ NFT Tracer stopped")
        except:
            pass

    def generate_traffic_load(self, target_pps: int, duration: int,
                               target_ip: str = "127.0.0.1") -> subprocess.Popen:
        """Generate traffic at specified packets per second"""
        print(f"  ↳ Generating traffic: {target_pps} pps for {duration}s...")

        # Calculate interval in microseconds
        if target_pps > 0:
            interval_us = int(1_000_000 / target_pps)
        else:
            interval_us = 1000

        # Use hping3 for traffic generation
        cmd = [
            "sudo", "hping3",
            "--flood" if target_pps > 10000 else f"-i u{interval_us}",
            "-S",  # SYN packets
            "-p", "80",
            "--rand-source",  # Random source IPs
            target_ip
        ]

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        print(f"  ✓ Traffic generator started (PID: {proc.pid})")
        return proc

    def measure_actual_pps(self, duration: int = 5) -> Tuple[int, float]:
        """Measure actual packets per second reaching the system"""
        print(f"  ↳ Measuring actual packet rate...")

        # Get initial packet count
        result_before = subprocess.run(
            ["cat", "/proc/net/snmp"],
            capture_output=True,
            text=True
        )

        packets_before = 0
        for line in result_before.stdout.split('\n'):
            if line.startswith('Ip:') and 'InReceives' not in line:
                parts = line.split()
                packets_before = int(parts[1])  # InReceives
                break

        time.sleep(duration)

        # Get final packet count
        result_after = subprocess.run(
            ["cat", "/proc/net/snmp"],
            capture_output=True,
            text=True
        )

        packets_after = 0
        for line in result_after.stdout.split('\n'):
            if line.startswith('Ip:') and 'InReceives' not in line:
                parts = line.split()
                packets_after = int(parts[1])
                break

        packets_received = packets_after - packets_before
        actual_pps = int(packets_received / duration)

        print(f"  ✓ Actual packet rate: {actual_pps} pps")
        return actual_pps, 0.0

    def monitor_memory_usage(self, duration: int):
        """Monitor memory usage over time"""
        start_time = time.time()
        self.memory_samples = []

        while time.time() - start_time < duration:
            mem_info = psutil.virtual_memory()
            mem_mb = (mem_info.total - mem_info.available) / (1024 * 1024)
            self.memory_samples.append(mem_mb)
            time.sleep(1)

    def calculate_memory_growth_rate(self) -> float:
        """Calculate memory growth rate in MB/min"""
        if len(self.memory_samples) < 2:
            return 0.0

        # Linear regression to find growth rate
        n = len(self.memory_samples)
        x = list(range(n))
        y = self.memory_samples

        # Calculate slope (growth rate per second)
        x_mean = sum(x) / n
        y_mean = sum(y) / n

        numerator = sum((x[i] - x_mean) * (y[i] - y_mean) for i in range(n))
        denominator = sum((x[i] - x_mean) ** 2 for i in range(n))

        if denominator == 0:
            return 0.0

        slope_per_sec = numerator / denominator
        growth_per_min = slope_per_sec * 60

        return growth_per_min

    def calculate_websocket_latency(self) -> float:
        """Calculate average WebSocket latency"""
        if not self.websocket_latencies:
            return 0.0

        return sum(self.websocket_latencies) / len(self.websocket_latencies)

    def calculate_capture_rate(self, actual_pps: int) -> float:
        """Calculate event capture rate"""
        if actual_pps == 0:
            return 100.0

        # Estimate expected events based on packet rate
        # Each packet may generate multiple events (different kernel functions)
        # Assuming ~5 events per packet on average
        expected_events = actual_pps * 5

        if expected_events == 0:
            return 100.0

        capture_rate = (self.events_received / expected_events) * 100
        return min(capture_rate, 100.0)  # Cap at 100%

    def run_load_test(self, load_level: str, target_pps: int, duration: int = 60):
        """Run a single load test"""
        print(f"\n{'='*80}")
        print(f"Testing Load Level: {load_level} ({target_pps} pps)")
        print(f"{'='*80}")

        # Reset metrics
        self.events_received = 0
        self.websocket_latencies.clear()
        self.memory_samples = []

        # Start NFT Tracer
        session_id = f"realtime_{load_level}_{int(time.time())}"
        nft_session = self.start_nft_tracer_realtime(session_id)

        if not nft_session:
            print("  ✗ Could not start NFT Tracer, skipping...")
            return

        time.sleep(3)

        # Get initial memory
        mem_info = psutil.virtual_memory()
        self.start_memory = (mem_info.total - mem_info.available) / (1024 * 1024)

        # Start memory monitoring thread
        memory_thread = threading.Thread(
            target=self.monitor_memory_usage,
            args=(duration,),
            daemon=True
        )
        memory_thread.start()

        # Start traffic generation
        traffic_proc = self.generate_traffic_load(target_pps, duration)

        time.sleep(2)

        # Measure actual packet rate
        actual_pps, packet_loss = self.measure_actual_pps(duration=10)

        # Monitor CPU usage
        cpu_samples = []
        for _ in range(10):
            cpu_samples.append(psutil.cpu_percent(interval=1))

        cpu_avg = sum(cpu_samples) / len(cpu_samples)

        # Wait for duration
        print(f"  ↳ Running test for {duration}s...")
        remaining = duration - 12  # Already waited ~12 seconds
        time.sleep(max(remaining, 0))

        # Stop traffic
        traffic_proc.terminate()
        try:
            traffic_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            traffic_proc.kill()

        # Wait for memory thread
        memory_thread.join(timeout=5)

        # Calculate metrics
        capture_rate = self.calculate_capture_rate(actual_pps)
        ws_latency = self.calculate_websocket_latency()
        memory_growth = self.calculate_memory_growth_rate()

        # Get final memory
        mem_info = psutil.virtual_memory()
        final_memory = (mem_info.total - mem_info.available) / (1024 * 1024)

        # Calculate event processing rate
        event_rate = int(self.events_received / duration) if duration > 0 else 0

        # Stop NFT Tracer
        self.stop_nft_tracer(nft_session)

        # Create result
        result = RealtimeMetrics(
            test_name=f"Load Test - {load_level}",
            load_level=load_level,
            target_pps=target_pps,
            actual_pps=actual_pps,
            capture_rate_percent=capture_rate,
            websocket_latency_ms=ws_latency,
            ui_fps=0,  # TODO: Measure UI FPS if possible
            alert_trigger_latency_ms=0.0,  # TODO: Measure alert latency
            memory_mb=final_memory,
            memory_growth_mb_per_min=memory_growth,
            cpu_usage_percent=cpu_avg,
            event_processing_rate=event_rate,
            packet_loss_percent=packet_loss,
            duration_sec=duration,
            timestamp=datetime.now().isoformat()
        )

        self.results.append(result)

        # Print results
        print(f"\n  Results:")
        print(f"    Target PPS: {target_pps}")
        print(f"    Actual PPS: {actual_pps}")
        print(f"    Capture Rate: {capture_rate:.2f}%")
        print(f"    Events Received: {self.events_received}")
        print(f"    Event Processing Rate: {event_rate} events/s")
        print(f"    WebSocket Latency: {ws_latency:.2f} ms")
        print(f"    CPU Usage: {cpu_avg:.2f}%")
        print(f"    Memory: {final_memory:.2f} MB")
        print(f"    Memory Growth Rate: {memory_growth:.2f} MB/min")

        time.sleep(10)

    def run_all_tests(self):
        """Run all load tests"""
        print("\n[2/5] Running load tests...")

        load_levels = [
            ("Low", 100),
            ("Medium", 1000),
            ("High", 10000),
            # ("Extreme", 50000),  # Uncomment for stress testing
        ]

        for load_level, target_pps in load_levels:
            try:
                self.run_load_test(load_level, target_pps, duration=60)
            except Exception as e:
                print(f"\n  ✗ Error during {load_level} load test: {e}")
                import traceback
                traceback.print_exc()
                continue

    def save_results(self):
        """Save results to JSON"""
        print("\n[3/5] Saving results...")

        output_file = os.path.join(self.results_dir, "scenario_3_results.json")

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

        # Print table
        print(f"\n{'Load Level':<12} {'Target PPS':<12} {'Actual PPS':<12} "
              f"{'Capture%':<10} {'WS Latency':<12} {'CPU%':<8} {'Mem Growth':<15}")
        print("-" * 95)

        for result in self.results:
            print(f"{result.load_level:<12} {result.target_pps:<12} "
                  f"{result.actual_pps:<12} {result.capture_rate_percent:>7.2f}%  "
                  f"{result.websocket_latency_ms:>8.2f} ms  {result.cpu_usage_percent:>5.2f}%  "
                  f"{result.memory_growth_mb_per_min:>10.2f} MB/min")

        print("\n" + "=" * 80)

        # Performance assessment
        print("\nPerformance Assessment:")

        for result in self.results:
            print(f"\n  {result.load_level} Load:")

            # Capture rate
            if result.capture_rate_percent >= 95:
                print(f"    Capture Rate: ✓ Excellent ({result.capture_rate_percent:.2f}%)")
            elif result.capture_rate_percent >= 90:
                print(f"    Capture Rate: ✓ Good ({result.capture_rate_percent:.2f}%)")
            else:
                print(f"    Capture Rate: ⚠ Degraded ({result.capture_rate_percent:.2f}%)")

            # WebSocket latency
            if result.websocket_latency_ms < 100:
                print(f"    WS Latency: ✓ Excellent ({result.websocket_latency_ms:.2f} ms)")
            elif result.websocket_latency_ms < 500:
                print(f"    WS Latency: ✓ Good ({result.websocket_latency_ms:.2f} ms)")
            else:
                print(f"    WS Latency: ⚠ High ({result.websocket_latency_ms:.2f} ms)")

            # CPU usage
            if result.cpu_usage_percent < 30:
                print(f"    CPU Usage: ✓ Low ({result.cpu_usage_percent:.2f}%)")
            elif result.cpu_usage_percent < 60:
                print(f"    CPU Usage: ⚠ Moderate ({result.cpu_usage_percent:.2f}%)")
            else:
                print(f"    CPU Usage: ✗ High ({result.cpu_usage_percent:.2f}%)")

            # Memory growth
            if result.memory_growth_mb_per_min < 10:
                print(f"    Memory Growth: ✓ Stable ({result.memory_growth_mb_per_min:.2f} MB/min)")
            elif result.memory_growth_mb_per_min < 20:
                print(f"    Memory Growth: ⚠ Moderate ({result.memory_growth_mb_per_min:.2f} MB/min)")
            else:
                print(f"    Memory Growth: ✗ High ({result.memory_growth_mb_per_min:.2f} MB/min)")

def main():
    """Main entry point"""
    tester = RealtimePerformanceTester()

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
    print("SCENARIO 3 COMPLETE")
    print("=" * 80)
    print("\nNext steps:")
    print("  1. Review results in: tests/results/scenario_3_results.json")
    print("  2. Run visualization: python3 tests/generate_comparison_report.py")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Kịch Bản 2: Edge Firewall với Netfilter Manager
================================================

Mục tiêu: Giám sát edge firewall với nhiều nftables rules, phát hiện:
- Rule thừa (không bao giờ match)
- Rule chặn nhầm (drop traffic hợp lệ)
- Phân bố packet theo layer (NIC, Netfilter, App)
- Verdict distribution (ACCEPT, DROP, REJECT, QUEUE)
- Đường đi packet qua tables/chains/rules

Môi trường:
- Namespace edge (Edge Firewall: 10.20.0.1/24)
- Namespace client (Legitimate Client: 10.20.0.2/24)
- Namespace attacker (Attacker: 10.20.0.3/24)
- Nftables với nhiều rules phức tạp

Author: NFT Tracer Development Team
Date: 2025-11-28
"""

import os
import sys
import time
import json
import subprocess
import signal
import requests
import socketio
from datetime import datetime
from typing import Dict, List, Tuple, Set
from dataclasses import dataclass, asdict, field
from collections import defaultdict, Counter

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

@dataclass
class RuleStats:
    """Statistics for a single nftables rule"""
    rule_id: int
    chain: str
    rule_text: str
    packets: int
    bytes: int
    verdict: str
    is_redundant: bool = False  # Rule thừa (counter = 0)
    is_problematic: bool = False  # Rule chặn nhầm
    hit_rate: float = 0.0  # Packets/second

@dataclass
class LayerStats:
    """Statistics per network layer"""
    layer: str
    total_packets: int
    dropped_packets: int
    accepted_packets: int
    other_verdicts: int

@dataclass
class TestResult:
    """Test result data structure"""
    test_case: str
    tool: str
    total_traffic_sent: int
    total_packets_detected: int
    layer_distribution: Dict[str, LayerStats]
    verdict_distribution: Dict[str, int]
    rule_stats: List[RuleStats]
    redundant_rules: List[int]  # Rule IDs
    problematic_rules: List[int]  # Rule IDs
    cpu_usage_avg: float
    cpu_usage_max: float
    memory_mb: float
    execution_time_sec: float
    timestamp: str
    nftables_counters: Dict[str, Dict[str, int]]

class EdgeFirewallTest:
    """Main test orchestrator for Edge Firewall Scenario"""

    def __init__(self):
        self.results: List[TestResult] = []
        self.nft_tracer_api = "http://localhost:5000/api"

        # Network configuration
        self.edge_ip = "10.20.0.1"
        self.client_ip = "10.20.0.2"
        self.attacker_ip = "10.20.0.3"
        self.admin_ip = "10.20.0.10"  # Simulated admin IP

        # Network namespace names
        self.edge_ns = "edge"
        self.client_ns = "client"
        self.attacker_ns = "attacker"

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

        # Realtime data collection
        self.realtime_events = []
        self.sio = None
        self.connected = False

        # Rule tracking
        self.rule_handles = {}  # chain -> [(handle, rule_text)]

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
                if self.login():
                    return True
                else:
                    print("  ⚠ Could not login - authentication may fail")
                    return False
            else:
                print(f"  ✗ NFT Tracer backend returned status {response.status_code}")
                return False
        except requests.exceptions.ConnectionError:
            print("  ✗ Cannot connect to NFT Tracer backend")
            print("\n  Please start the backend first:")
            print("    cd backend")
            print("    sudo python3 app.py")
            return False
        except Exception as e:
            print(f"  ✗ Error checking backend: {e}")
            return False

    def cleanup_old_environment(self):
        """Cleanup any old network namespaces and interfaces"""
        print("\n[Cleanup] Removing old network namespaces...")

        # Delete namespaces if they exist
        for ns in [self.edge_ns, self.client_ns, self.attacker_ns]:
            subprocess.run(["sudo", "ip", "netns", "del", ns],
                          stderr=subprocess.DEVNULL, check=False)

        # Delete veth pairs if they exist
        for veth in ["veth-edge", "veth-client", "veth-att"]:
            subprocess.run(["sudo", "ip", "link", "del", veth],
                          stderr=subprocess.DEVNULL, check=False)

        print("  ✓ Cleanup complete")

    def setup_network_namespaces(self):
        """Setup network namespaces for edge, client, and attacker"""
        print("\n[1/7] Setting up network namespaces...")

        # Create namespaces
        print("  ↳ Creating network namespaces...")
        subprocess.run(["sudo", "ip", "netns", "add", self.edge_ns], check=True)
        subprocess.run(["sudo", "ip", "netns", "add", self.client_ns], check=True)
        subprocess.run(["sudo", "ip", "netns", "add", self.attacker_ns], check=True)

        # Create veth pairs
        print("  ↳ Creating veth pairs...")
        # Edge <-> Client
        subprocess.run([
            "sudo", "ip", "link", "add", "veth-edge", "type", "veth",
            "peer", "name", "veth-client"
        ], check=True)

        # Edge <-> Attacker (simulated via bridge or separate veth)
        # For simplicity, we'll use a bridge in edge namespace
        subprocess.run([
            "sudo", "ip", "link", "add", "veth-edge-att", "type", "veth",
            "peer", "name", "veth-att"
        ], check=True)

        # Move interfaces to namespaces
        print("  ↳ Moving interfaces to namespaces...")
        subprocess.run(["sudo", "ip", "link", "set", "veth-edge", "netns", self.edge_ns], check=True)
        subprocess.run(["sudo", "ip", "link", "set", "veth-client", "netns", self.client_ns], check=True)
        subprocess.run(["sudo", "ip", "link", "set", "veth-edge-att", "netns", self.edge_ns], check=True)
        subprocess.run(["sudo", "ip", "link", "set", "veth-att", "netns", self.attacker_ns], check=True)

        # Configure IP addresses
        print("  ↳ Configuring IP addresses...")
        # Edge namespace
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "ip", "addr", "add", f"{self.edge_ip}/24", "dev", "veth-edge"
        ], check=True)
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "ip", "addr", "add", "10.20.0.254/24", "dev", "veth-edge-att"
        ], check=True)

        # Client namespace
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "ip", "addr", "add", f"{self.client_ip}/24", "dev", "veth-client"
        ], check=True)

        # Attacker namespace
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.attacker_ns,
            "ip", "addr", "add", f"{self.attacker_ip}/24", "dev", "veth-att"
        ], check=True)

        # Bring up interfaces
        print("  ↳ Bringing up interfaces...")
        for ns in [self.edge_ns, self.client_ns, self.attacker_ns]:
            subprocess.run(["sudo", "ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"], check=True)

        subprocess.run(["sudo", "ip", "netns", "exec", self.edge_ns, "ip", "link", "set", "veth-edge", "up"], check=True)
        subprocess.run(["sudo", "ip", "netns", "exec", self.edge_ns, "ip", "link", "set", "veth-edge-att", "up"], check=True)
        subprocess.run(["sudo", "ip", "netns", "exec", self.client_ns, "ip", "link", "set", "veth-client", "up"], check=True)
        subprocess.run(["sudo", "ip", "netns", "exec", self.attacker_ns, "ip", "link", "set", "veth-att", "up"], check=True)

        # Add routes
        print("  ↳ Adding routes...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "ip", "route", "add", "default", "via", self.edge_ip
        ], check=True)

        subprocess.run([
            "sudo", "ip", "netns", "exec", self.attacker_ns,
            "ip", "route", "add", "default", "via", "10.20.0.254"
        ], check=True)

        # Test connectivity with ping
        print("  ↳ Testing connectivity (ping)...")
        result = subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "ping", "-c", "2", "-W", "1", self.edge_ip
        ], capture_output=True, text=True)

        if result.returncode == 0:
            print("  ✓ Network connectivity verified (client -> edge)")
        else:
            print("  ⚠ Warning: Ping failed, but continuing...")

        print("  ✓ Network namespaces setup complete\n")

    def configure_nftables_in_edge(self):
        """Configure nftables firewall rules in edge namespace"""
        print("\n[2/7] Configuring nftables in edge namespace...")

        # Flush existing rules in edge namespace
        print("  ↳ Flushing existing nftables rules...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "flush", "ruleset"
        ], check=False)

        # Create table and chains
        print("  ↳ Creating nftables table and chains...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "table", "inet", "edgefilter"
        ], check=True)

        # Prerouting chain
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "chain", "inet", "edgefilter", "prerouting",
            "{", "type", "filter", "hook", "prerouting", "priority", "0", ";", "}"
        ], check=True)

        # Input chain
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "chain", "inet", "edgefilter", "input",
            "{", "type", "filter", "hook", "input", "priority", "0", ";", "policy", "accept", ";", "}"
        ], check=True)

        # Forward chain (optional, for completeness)
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "chain", "inet", "edgefilter", "forward",
            "{", "type", "filter", "hook", "forward", "priority", "0", ";", "}"
        ], check=True)

        print("\n  ↳ Adding firewall rules...")

        # ===== PREROUTING CHAIN RULES =====
        print("  ↳ Prerouting chain rules:")

        # Rule 1: Log all incoming traffic (for tracing)
        print("    - Rule 1: Enable trace for all packets")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "prerouting",
            "meta", "nftrace", "set", "1", "counter"
        ], check=True)

        # ===== INPUT CHAIN RULES =====
        print("  ↳ Input chain rules:")

        # Rule 2: Allow established/related (should match most traffic)
        print("    - Rule 2: Allow established/related connections")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ct", "state", "established,related", "counter", "accept"
        ], check=True)

        # Rule 3: Allow loopback
        print("    - Rule 3: Allow loopback")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "iif", "lo", "counter", "accept"
        ], check=True)

        # Rule 4: Allow ICMP (ping)
        print("    - Rule 4: Allow ICMP")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ip", "protocol", "icmp", "counter", "accept"
        ], check=True)

        # Rule 5: Allow HTTP from client (legitimate)
        print("    - Rule 5: Allow HTTP (port 80) from client")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ip", "saddr", self.client_ip,
            "tcp", "dport", "80", "counter", "accept"
        ], check=True)

        # Rule 6: Allow SSH from admin IP (simulated, will never match)
        print("    - Rule 6: Allow SSH from admin IP (REDUNDANT - will never match)")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ip", "saddr", self.admin_ip,
            "tcp", "dport", "22", "counter", "accept"
        ], check=True)

        # Rule 7: Allow HTTPS (port 443) - but we won't send any (REDUNDANT)
        print("    - Rule 7: Allow HTTPS (port 443) - REDUNDANT")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "tcp", "dport", "443", "counter", "accept"
        ], check=True)

        # Rule 8: Drop all from attacker subnet (10.20.0.3/32)
        print("    - Rule 8: Drop all from attacker")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ip", "saddr", self.attacker_ip,
            "counter", "drop"
        ], check=True)

        # Rule 9: PROBLEMATIC - Drop port 8080 (but we'll send legitimate traffic there)
        print("    - Rule 9: Drop port 8080 - PROBLEMATIC (blocks legitimate traffic)")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "tcp", "dport", "8080", "counter", "drop"
        ], check=True)

        # Rule 10: Rate limit on port 9999
        print("    - Rule 10: Rate limit port 9999")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "tcp", "dport", "9999",
            "limit", "rate", "over", "10/second", "counter", "drop"
        ], check=True)

        # Rule 11: REDUNDANT - Allow DNS from specific IP (will never match)
        print("    - Rule 11: Allow DNS from 192.168.1.1 - REDUNDANT")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ip", "saddr", "192.168.1.1",
            "udp", "dport", "53", "counter", "accept"
        ], check=True)

        # Rule 12: Accept all other traffic (default policy)
        print("    - Rule 12: Accept all other traffic (default)")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "counter", "accept"
        ], check=True)

        # Show current ruleset
        print("\n  Current nftables ruleset in edge namespace:")
        result = subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "list", "ruleset"
        ], capture_output=True, text=True)
        print("  " + result.stdout.replace("\n", "\n  "))

        print("  ✓ Nftables configuration complete\n")

    def start_nft_monitor_trace(self):
        """Start nft monitor trace in background"""
        print("  ↳ Starting nft monitor trace in edge namespace...")

        trace_file = os.path.join(self.results_dir, "scenario_2_nft_trace.log")
        trace_proc = subprocess.Popen([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "monitor", "trace"
        ], stdout=open(trace_file, "w"), stderr=subprocess.PIPE, text=True)

        time.sleep(1)
        print(f"  ✓ nft monitor trace started (logging to {trace_file})")
        return trace_proc

    def stop_nft_monitor_trace(self, proc):
        """Stop nft monitor trace"""
        if proc:
            print("  ↳ Stopping nft monitor trace...")
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            print("  ✓ nft monitor trace stopped")

    def setup_realtime_websocket(self, session_id: str):
        """Setup WebSocket connection for realtime events"""
        print("  ↳ Setting up WebSocket connection...")

        self.realtime_events = []
        self.sio = socketio.Client(logger=False, engineio_logger=False)

        @self.sio.on('connect')
        def on_connect():
            self.connected = True
            print("  ✓ WebSocket connected")
            self.sio.emit('join_session', {'session_id': session_id})

        @self.sio.on('disconnect')
        def on_disconnect():
            self.connected = False
            print("  ✓ WebSocket disconnected")

        @self.sio.on('packet_event')
        def on_packet_event(data):
            self.realtime_events.append(data)

        @self.sio.on('error')
        def on_error(data):
            print(f"  ⚠ WebSocket error: {data}")

        try:
            self.sio.connect(
                'http://localhost:5000',
                auth={'token': self.access_token},
                transports=['websocket', 'polling']
            )
            time.sleep(1)
            return True
        except Exception as e:
            print(f"  ✗ Failed to connect WebSocket: {e}")
            return False

    def disconnect_websocket(self):
        """Disconnect WebSocket"""
        if self.sio and self.connected:
            print("  ↳ Disconnecting WebSocket...")
            self.sio.disconnect()
            time.sleep(0.5)

    def start_nft_tracer_realtime(self, session_id: str) -> str:
        """Start NFT Tracer session in realtime mode"""
        print("  ↳ Starting NFT Tracer realtime session...")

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
                print(f"  ✓ NFT Tracer realtime session started: {session_data.get('session_id')}")
                return session_data.get('session_id')
            else:
                print(f"  ✗ Failed to start NFT Tracer (HTTP {response.status_code})")
                return None

        except Exception as e:
            print(f"  ✗ Error starting NFT Tracer: {e}")
            return None

    def stop_nft_tracer(self, session_id: str) -> Dict:
        """Stop NFT Tracer session and get results"""
        print("  ↳ Stopping NFT Tracer session...")

        response = requests.delete(
            f"{self.nft_tracer_api}/sessions/{session_id}",
            headers=self.get_auth_headers()
        )

        if response.status_code != 200:
            print(f"  ✗ Failed to stop session: {response.text}")
            return {}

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

    def generate_legitimate_traffic(self):
        """Generate legitimate traffic from client"""
        print("\n  ↳ Generating legitimate traffic from client...")

        traffic_count = 0

        # 1. ICMP ping (should be allowed)
        print("    - Sending ICMP pings...")
        result = subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "ping", "-c", "20", "-i", "0.1", self.edge_ip
        ], capture_output=True, text=True)
        traffic_count += 20

        # 2. HTTP traffic (port 80, allowed from client)
        print("    - Sending HTTP traffic (port 80)...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "hping3", "-c", "50", "-i", "u10000", "-S", "-p", "80", self.edge_ip
        ], capture_output=True, text=True)
        traffic_count += 50

        # 3. HTTPS traffic (port 443, allowed but rare)
        print("    - Sending HTTPS traffic (port 443)...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "hping3", "-c", "10", "-i", "u10000", "-S", "-p", "443", self.edge_ip
        ], capture_output=True, text=True)
        traffic_count += 10

        print(f"  ✓ Sent ~{traffic_count} legitimate packets")
        return traffic_count

    def generate_problematic_traffic(self):
        """Generate traffic that will be blocked by problematic rules"""
        print("\n  ↳ Generating traffic to port 8080 (will be blocked by problematic rule)...")

        # Port 8080 traffic from client (should be legitimate but will be dropped)
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "hping3", "-c", "30", "-i", "u10000", "-S", "-p", "8080", self.edge_ip
        ], capture_output=True, text=True)

        print("  ✓ Sent 30 packets to port 8080 (blocked by rule 9)")
        return 30

    def generate_attack_traffic(self):
        """Generate attack traffic from attacker namespace"""
        print("\n  ↳ Generating attack traffic from attacker...")

        traffic_count = 0

        # 1. Attacker tries to access various ports
        print("    - Attack: Scanning multiple ports...")
        for port in [22, 80, 443, 3306, 5432, 8080]:
            subprocess.run([
                "sudo", "ip", "netns", "exec", self.attacker_ns,
                "hping3", "-c", "10", "-i", "u5000", "-S", "-p", str(port), self.edge_ip
            ], capture_output=True, text=True)
            traffic_count += 10

        # 2. Rate limit test on port 9999
        print("    - Attack: Rate limit test on port 9999...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "hping3", "-c", "100", "-i", "u1000", "-S", "-p", "9999", self.edge_ip
        ], capture_output=True, text=True)
        traffic_count += 100

        print(f"  ✓ Sent ~{traffic_count} attack packets")
        return traffic_count

    def get_nftables_counters(self) -> Dict[str, Dict[str, int]]:
        """Get all nftables counters from edge namespace"""
        result = subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "list", "ruleset"
        ], capture_output=True, text=True)

        counters = {
            'prerouting': {},
            'input': {},
            'forward': {}
        }

        current_chain = None
        rule_num = 0

        for line in result.stdout.split('\n'):
            # Detect chain
            if 'chain prerouting' in line:
                current_chain = 'prerouting'
                rule_num = 0
            elif 'chain input' in line:
                current_chain = 'input'
                rule_num = 0
            elif 'chain forward' in line:
                current_chain = 'forward'
                rule_num = 0

            # Extract counter
            if 'counter packets' in line and current_chain:
                rule_num += 1
                parts = line.split('counter packets')
                if len(parts) > 1:
                    count_parts = parts[1].strip().split()
                    if len(count_parts) >= 1:
                        packets = int(count_parts[0])
                        counters[current_chain][f'rule_{rule_num}'] = packets

        return counters

    def analyze_realtime_events(self) -> Dict:
        """Analyze collected realtime events"""
        print(f"  ↳ Analyzing {len(self.realtime_events)} realtime events...")

        # Verdict distribution
        verdict_counts = defaultdict(int)

        # Layer distribution
        layer_counts = defaultdict(lambda: {
            'total': 0, 'dropped': 0, 'accepted': 0, 'other': 0
        })

        # Unique IPs
        unique_src_ips = set()
        unique_dst_ips = set()

        for event in self.realtime_events:
            verdict = event.get('verdict', 'UNKNOWN')
            verdict_counts[verdict] += 1

            # Track by layer
            layer = event.get('layer', 'Unknown')
            layer_counts[layer]['total'] += 1

            if verdict == 'DROP':
                layer_counts[layer]['dropped'] += 1
            elif verdict == 'ACCEPT':
                layer_counts[layer]['accepted'] += 1
            else:
                layer_counts[layer]['other'] += 1

            # Track IPs
            src_ip = event.get('src_ip', '')
            dst_ip = event.get('dst_ip', '')
            if src_ip:
                unique_src_ips.add(src_ip)
            if dst_ip:
                unique_dst_ips.add(dst_ip)

        print(f"  ✓ Analysis complete:")
        print(f"    - Total events: {len(self.realtime_events)}")
        print(f"    - Verdict distribution: {dict(verdict_counts)}")
        print(f"    - Unique source IPs: {len(unique_src_ips)}")
        print(f"    - Layer distribution: {dict(layer_counts)}")

        return {
            'total_events': len(self.realtime_events),
            'verdict_counts': dict(verdict_counts),
            'layer_counts': dict(layer_counts),
            'unique_src_ips': len(unique_src_ips),
            'unique_dst_ips': len(unique_dst_ips)
        }

    def analyze_rules(self, counters: Dict[str, Dict[str, int]]) -> Tuple[List[RuleStats], List[int], List[int]]:
        """Analyze rules to find redundant and problematic ones"""
        print("\n  ↳ Analyzing rules for issues...")

        rule_stats = []
        redundant_rules = []
        problematic_rules = []

        # Analyze input chain rules
        rule_definitions = [
            (1, "prerouting", "meta nftrace set 1", "CONTINUE"),
            (2, "input", "ct state established,related accept", "ACCEPT"),
            (3, "input", "iif lo accept", "ACCEPT"),
            (4, "input", "ip protocol icmp accept", "ACCEPT"),
            (5, "input", f"ip saddr {self.client_ip} tcp dport 80 accept", "ACCEPT"),
            (6, "input", f"ip saddr {self.admin_ip} tcp dport 22 accept", "ACCEPT"),  # REDUNDANT
            (7, "input", "tcp dport 443 accept", "ACCEPT"),  # May be REDUNDANT
            (8, "input", f"ip saddr {self.attacker_ip} drop", "DROP"),
            (9, "input", "tcp dport 8080 drop", "DROP"),  # PROBLEMATIC
            (10, "input", "tcp dport 9999 limit rate over 10/second drop", "DROP"),
            (11, "input", "ip saddr 192.168.1.1 udp dport 53 accept", "ACCEPT"),  # REDUNDANT
            (12, "input", "accept", "ACCEPT"),
        ]

        for rule_id, chain, rule_text, verdict in rule_definitions:
            # Get counter from nftables
            counter_key = f'rule_{rule_id}' if chain == 'input' else f'rule_1'
            packets = counters.get(chain, {}).get(counter_key, 0)

            stat = RuleStats(
                rule_id=rule_id,
                chain=chain,
                rule_text=rule_text,
                packets=packets,
                bytes=0,  # Not tracking bytes for now
                verdict=verdict
            )

            # Check if redundant (counter = 0)
            if packets == 0:
                stat.is_redundant = True
                redundant_rules.append(rule_id)
                print(f"    ⚠ Rule {rule_id} is REDUNDANT (0 packets): {rule_text}")

            # Check if problematic (rule 9 blocks legitimate traffic)
            if rule_id == 9:
                stat.is_problematic = True
                problematic_rules.append(rule_id)
                print(f"    ⚠ Rule {rule_id} is PROBLEMATIC (blocks port 8080): {rule_text}")

            rule_stats.append(stat)

        print(f"\n  ✓ Found {len(redundant_rules)} redundant rules")
        print(f"  ✓ Found {len(problematic_rules)} problematic rules")

        return rule_stats, redundant_rules, problematic_rules

    def measure_system_resources(self) -> Tuple[float, float]:
        """Measure CPU and memory usage"""
        result = subprocess.run(
            ["top", "-bn1"],
            capture_output=True, text=True
        )

        for line in result.stdout.split('\n'):
            if 'Cpu(s)' in line:
                parts = line.split(',')
                for part in parts:
                    if 'id' in part:
                        idle = float(part.split()[0])
                        cpu_usage = 100.0 - idle
                        return cpu_usage, 0.0

        return 0.0, 0.0

    def run_test_scenario(self):
        """Run the main test scenario"""
        print("\n" + "=" * 80)
        print("SCENARIO 2: EDGE FIREWALL WITH NETFILTER MANAGER")
        print("=" * 80)

        # Start nft monitor trace
        trace_proc = self.start_nft_monitor_trace()

        time.sleep(1)

        print("\n[3/7] Testing with NFT Tracer Realtime Mode")
        print("=" * 80)

        session_id = f"edge_firewall_{int(time.time())}"

        # Setup WebSocket
        ws_connected = self.setup_realtime_websocket(session_id)

        start_time = time.time()
        cpu_before, _ = self.measure_system_resources()

        # Start NFT Tracer
        nft_session = self.start_nft_tracer_realtime(session_id)

        if nft_session:
            time.sleep(2)

            print("\n[4/7] Generating Traffic")
            print("=" * 80)

            # Phase 1: Legitimate traffic
            print("\n--- Phase 1: Legitimate Traffic ---")
            legit_count = self.generate_legitimate_traffic()

            time.sleep(2)

            # Phase 2: Problematic traffic (will be blocked)
            print("\n--- Phase 2: Traffic to Problematic Rule ---")
            problem_count = self.generate_problematic_traffic()

            time.sleep(2)

            # Phase 3: Attack traffic
            print("\n--- Phase 3: Attack Traffic ---")
            attack_count = self.generate_attack_traffic()

            time.sleep(3)

            # Get nftables counters
            print("\n[5/7] Collecting Nftables Counters")
            print("=" * 80)
            nft_counters = self.get_nftables_counters()

            print("  Nftables counters:")
            for chain, rules in nft_counters.items():
                if rules:
                    print(f"    {chain}: {rules}")

            # Stop NFT Tracer
            stats = self.stop_nft_tracer(nft_session)

            # Disconnect WebSocket
            self.disconnect_websocket()

            cpu_after, _ = self.measure_system_resources()
            execution_time = time.time() - start_time

            # Analyze realtime events
            print("\n[6/7] Analyzing Results")
            print("=" * 80)
            analysis = self.analyze_realtime_events()

            # Analyze rules
            rule_stats, redundant_rules, problematic_rules = self.analyze_rules(nft_counters)

            # Calculate metrics
            total_sent = legit_count + problem_count + attack_count

            # Store result
            result = TestResult(
                test_case="Edge_Firewall_Analysis",
                tool="NFT Tracer Realtime",
                total_traffic_sent=total_sent,
                total_packets_detected=analysis['total_events'],
                layer_distribution={},  # Populated from analysis
                verdict_distribution=analysis['verdict_counts'],
                rule_stats=rule_stats,
                redundant_rules=redundant_rules,
                problematic_rules=problematic_rules,
                cpu_usage_avg=(cpu_before + cpu_after) / 2,
                cpu_usage_max=max(cpu_before, cpu_after),
                memory_mb=0.0,
                execution_time_sec=execution_time,
                timestamp=datetime.now().isoformat(),
                nftables_counters=nft_counters
            )

            self.results.append(result)

            # Print results summary
            self.print_results_summary(result, total_sent, legit_count, problem_count, attack_count)

        # Stop nft monitor trace
        self.stop_nft_monitor_trace(trace_proc)

    def print_results_summary(self, result, total_sent, legit_count, problem_count, attack_count):
        """Print comprehensive results summary"""
        print("\n" + "=" * 80)
        print("TEST RESULTS SUMMARY")
        print("=" * 80)

        print(f"\nTraffic Generated:")
        print(f"  Legitimate traffic: {legit_count} packets")
        print(f"  Problematic traffic (port 8080): {problem_count} packets")
        print(f"  Attack traffic: {attack_count} packets")
        print(f"  Total sent: {total_sent} packets")

        print(f"\nNFT Tracer Detection:")
        print(f"  Total events detected: {result.total_packets_detected}")
        print(f"  Verdict distribution: {result.verdict_distribution}")

        print(f"\nRule Analysis:")
        print(f"  Total rules: {len(result.rule_stats)}")
        print(f"  Redundant rules: {len(result.redundant_rules)} - {result.redundant_rules}")
        print(f"  Problematic rules: {len(result.problematic_rules)} - {result.problematic_rules}")

        print(f"\nRedundant Rules Details:")
        for rule in result.rule_stats:
            if rule.is_redundant:
                print(f"  Rule {rule.rule_id}: {rule.rule_text}")
                print(f"    Counter: {rule.packets} packets (NEVER MATCHED)")

        print(f"\nProblematic Rules Details:")
        for rule in result.rule_stats:
            if rule.is_problematic:
                print(f"  Rule {rule.rule_id}: {rule.rule_text}")
                print(f"    Counter: {rule.packets} packets")
                print(f"    Issue: Blocks legitimate traffic to port 8080")

        print(f"\nPerformance:")
        print(f"  CPU Usage: {result.cpu_usage_avg:.2f}%")
        print(f"  Execution Time: {result.execution_time_sec:.2f}s")

        print(f"\n" + "=" * 80)
        print("RECOMMENDATIONS FOR NETFILTER MANAGER")
        print("=" * 80)
        print(f"""
1. Remove Redundant Rules:
   - Rule 6: SSH from {self.admin_ip} (never matches - no traffic from this IP)
   - Rule 7: HTTPS port 443 (rarely matches - consider if needed)
   - Rule 11: DNS from 192.168.1.1 (never matches - wrong subnet)

2. Fix Problematic Rules:
   - Rule 9: Currently drops ALL port 8080 traffic
   - Recommendation: Change to allow port 8080 from trusted sources
   - Suggested fix: Replace with "ip saddr {self.client_ip} tcp dport 8080 accept"

3. Rule Optimization:
   - Move frequently matched rules (established/related) to top
   - Consider combining similar rules
   - Add logging to suspicious traffic before dropping

4. Security Improvements:
   - Rule 8 correctly blocks attacker IP
   - Consider adding rate limiting to more services
   - Add explicit DROP at end of chain (currently accepts all)
""")

    def save_results(self):
        """Save results to JSON file"""
        print("\n[7/7] Saving results...")

        output_file = os.path.join(self.results_dir, "scenario_2_results.json")

        # Convert rule_stats to dict
        results_data = {
            'scenario': 'Edge Firewall with Netfilter Manager',
            'timestamp': datetime.now().isoformat(),
            'configuration': {
                'edge_ip': self.edge_ip,
                'client_ip': self.client_ip,
                'attacker_ip': self.attacker_ip,
                'admin_ip': self.admin_ip
            },
            'results': [{
                **asdict(r),
                'rule_stats': [asdict(rs) for rs in r.rule_stats]
            } for r in self.results],
            'realtime_events_count': len(self.realtime_events)
        }

        with open(output_file, 'w') as f:
            json.dump(results_data, f, indent=2)

        print(f"  ✓ Results saved to {output_file}")

        # Save realtime events
        events_file = os.path.join(self.results_dir, "scenario_2_realtime_events.json")
        with open(events_file, 'w') as f:
            json.dump(self.realtime_events, f, indent=2)

        print(f"  ✓ Realtime events saved to {events_file}")

        # Generate report
        self.generate_report()

    def generate_report(self):
        """Generate markdown report"""
        if not self.results:
            return

        report_file = os.path.join(self.results_dir, "scenario_2_report.md")
        result = self.results[0]

        with open(report_file, 'w') as f:
            f.write("# Edge Firewall Analysis Report\n\n")
            f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            f.write("## Executive Summary\n\n")
            f.write(f"This report analyzes the edge firewall configuration and identifies:\n")
            f.write(f"- **{len(result.redundant_rules)} redundant rules** (never match traffic)\n")
            f.write(f"- **{len(result.problematic_rules)} problematic rules** (block legitimate traffic)\n")
            f.write(f"- Packet flow through {len(result.rule_stats)} firewall rules\n\n")

            f.write("## Test Configuration\n\n")
            f.write(f"- **Edge Firewall:** {self.edge_ip}\n")
            f.write(f"- **Client:** {self.client_ip}\n")
            f.write(f"- **Attacker:** {self.attacker_ip}\n")
            f.write(f"- **Test Duration:** {result.execution_time_sec:.2f}s\n\n")

            f.write("## Traffic Summary\n\n")
            f.write(f"| Type | Packets |\n")
            f.write(f"|------|--------|\n")
            f.write(f"| Total Sent | {result.total_traffic_sent} |\n")
            f.write(f"| Total Detected | {result.total_packets_detected} |\n\n")

            f.write("## Verdict Distribution\n\n")
            for verdict, count in result.verdict_distribution.items():
                f.write(f"- **{verdict}:** {count}\n")
            f.write("\n")

            f.write("## Rule Analysis\n\n")
            f.write("| Rule ID | Chain | Packets | Verdict | Status |\n")
            f.write("|---------|-------|---------|---------|--------|\n")
            for rule in result.rule_stats:
                status = ""
                if rule.is_redundant:
                    status = "⚠️ REDUNDANT"
                elif rule.is_problematic:
                    status = "❌ PROBLEMATIC"
                elif rule.packets > 100:
                    status = "✅ Active"
                else:
                    status = "ℹ️ Low usage"

                f.write(f"| {rule.rule_id} | {rule.chain} | {rule.packets} | {rule.verdict} | {status} |\n")
            f.write("\n")

            f.write("## Redundant Rules (Recommend Removal)\n\n")
            for rule in result.rule_stats:
                if rule.is_redundant:
                    f.write(f"### Rule {rule.rule_id}\n")
                    f.write(f"- **Rule:** `{rule.rule_text}`\n")
                    f.write(f"- **Packets:** {rule.packets}\n")
                    f.write(f"- **Issue:** Never matches any traffic\n")
                    f.write(f"- **Recommendation:** Remove this rule to clean up ruleset\n\n")

            f.write("## Problematic Rules (Require Fix)\n\n")
            for rule in result.rule_stats:
                if rule.is_problematic:
                    f.write(f"### Rule {rule.rule_id}\n")
                    f.write(f"- **Rule:** `{rule.rule_text}`\n")
                    f.write(f"- **Packets:** {rule.packets}\n")
                    f.write(f"- **Issue:** Blocks legitimate traffic to port 8080\n")
                    f.write(f"- **Recommendation:** Change to allow port 8080 from trusted IPs\n")
                    f.write(f"- **Suggested Fix:** `ip saddr {self.client_ip} tcp dport 8080 accept`\n\n")

            f.write("## Performance Metrics\n\n")
            f.write(f"- **CPU Usage:** {result.cpu_usage_avg:.2f}%\n")
            f.write(f"- **Execution Time:** {result.execution_time_sec:.2f}s\n\n")

            f.write("## Recommendations\n\n")
            f.write("1. **Immediate Actions:**\n")
            f.write(f"   - Fix Rule 9 to allow port 8080 from trusted sources\n")
            f.write(f"   - Remove {len(result.redundant_rules)} redundant rules\n\n")

            f.write("2. **Optimization:**\n")
            f.write("   - Move high-traffic rules to top of chain\n")
            f.write("   - Combine similar rules where possible\n")
            f.write("   - Add explicit default DROP policy\n\n")

            f.write("3. **Monitoring:**\n")
            f.write("   - Continue monitoring with NFT Tracer\n")
            f.write("   - Set alerts for rule counter = 0 (potential redundancy)\n")
            f.write("   - Review logs for blocked legitimate traffic\n")

        print(f"  ✓ Report generated: {report_file}")

    def cleanup_environment(self):
        """Cleanup test environment"""
        print("\n[Cleanup] Cleaning up...")

        # Delete namespaces
        for ns in [self.edge_ns, self.client_ns, self.attacker_ns]:
            subprocess.run(["sudo", "ip", "netns", "del", ns],
                          stderr=subprocess.DEVNULL, check=False)

        print("  ✓ Cleanup complete\n")

def main():
    """Main entry point"""
    tester = EdgeFirewallTest()

    try:
        # Check backend
        if not tester.check_backend_availability():
            print("\n⚠ Warning: NFT Tracer backend is not available")
            print("Please start the backend first:")
            print("  cd backend")
            print("  sudo python3 app.py")
            return

        # Cleanup old environment
        tester.cleanup_old_environment()

        # Setup environment
        tester.setup_network_namespaces()
        tester.configure_nftables_in_edge()

        # Run test
        tester.run_test_scenario()

        # Save results
        tester.save_results()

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
    print("\nResults saved to:")
    print(f"  - {os.path.join(tester.results_dir, 'scenario_2_results.json')}")
    print(f"  - {os.path.join(tester.results_dir, 'scenario_2_realtime_events.json')}")
    print(f"  - {os.path.join(tester.results_dir, 'scenario_2_report.md')}")
    print(f"  - {os.path.join(tester.results_dir, 'scenario_2_nft_trace.log')}")
    print("\nNext steps:")
    print("  1. Review the detailed report for rule recommendations")
    print("  2. Use Netfilter Manager UI to fix problematic rules")
    print("  3. Remove redundant rules to optimize performance")


if __name__ == "__main__":
    main()

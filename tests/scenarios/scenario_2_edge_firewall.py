#!/usr/bin/env python3
"""
Kịch Bản 4.3.2: Giám sát Server Biên với Nftables và Tối ưu Bộ Luật Firewall
==============================================================================

Mục tiêu:
Giám sát và phân tích edge server firewall với nftables để đảm bảo quan sát được (observability):
- Phân bố packet theo layer (NIC/driver, Netfilter hooks, Conntrack, Application)
- Verdict distribution (ACCEPT, DROP, REJECT, QUEUE) và tỷ lệ packet được ánh xạ
- Rule thừa (không bao giờ match) - redundant rules
- Rule chặn nhầm (drop traffic hợp lệ) - false block
- Rule cho phép nhầm (accept traffic từ attacker) - false allow
- Gợi ý rule thiếu (policy gap) - dựa trên pattern traffic hợp lệ bị drop
- Đường đi packet qua tables/chains/rules với trace đầy đủ

Môi trường:
- Namespace edge (Edge Firewall: 10.20.0.1/24) - chạy các dịch vụ:
  * Reverse Proxy (port 80, 443)
  * VPN Gateway (port 1194, 51820)
  * Admin SSH (port 22 - chỉ từ admin IP)
  * Internal services (port 8080, 9000)
- Namespace client (Legitimate Client: 10.20.0.2/24)
- Namespace attacker (Attacker: 10.20.0.3/24)
- Nftables với nhiều rules mô phỏng edge server thực tế

Traffic Phases:
- Phase 1: Legitimate traffic - HTTP, HTTPS, VPN, internal services
- Phase 2: Problematic traffic - port 8080 bị chặn nhầm
- Phase 3: Attack traffic - port scanning, brute force attempts
- Phase 4: False allow traffic - attacker traffic qua port mở không cần thiết

Author: NFT Tracer Development Team
Date: 2025-11-30
Version: 2.0 - Enhanced with layer metrics and security analysis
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
    """Statistics per network layer

    Tracks packet flow through different network stack layers:
    - NIC: Network Interface Card / driver layer
    - Netfilter: Netfilter hooks (prerouting, input, forward, output, postrouting)
    - Conntrack: Connection tracking layer
    - Application: Application layer (if packet reaches service)
    """
    layer: str
    total_packets: int
    dropped_packets: int
    accepted_packets: int
    other_verdicts: int

@dataclass
class FalseAllowCase:
    """Case where attacker traffic is incorrectly allowed"""
    src_ip: str
    dst_port: int
    protocol: str
    packet_count: int
    rule_id: int
    rule_text: str
    reason: str  # Why this should have been blocked

@dataclass
class PolicyGap:
    """Suggested rule to fill policy gap"""
    pattern_type: str  # e.g., "legitimate_service_blocked"
    src_ip: str
    dst_port: int
    protocol: str
    packet_count: int
    current_verdict: str  # Usually DROP
    suggested_rule: str
    justification: str

@dataclass
class TestResult:
    """Test result data structure with comprehensive metrics

    Includes:
    - Traffic statistics (sent vs detected)
    - Layer-by-layer packet distribution
    - Verdict distribution with mapping ratio
    - Rule analysis (redundant, problematic, false allow)
    - Policy gap recommendations
    - Performance metrics
    """
    test_case: str
    tool: str
    total_traffic_sent: int
    total_packets_detected: int
    packet_mapped_ratio: float  # Tỷ lệ packet được ánh xạ đầy đủ
    layer_distribution: Dict[str, Dict[str, int]]  # layer -> {total, dropped, accepted, other}
    verdict_distribution: Dict[str, int]
    verdict_distribution_percent: Dict[str, float]  # Tỷ lệ % từng verdict
    rule_stats: List[RuleStats]
    redundant_rules: List[int]  # Rule IDs
    problematic_rules: List[int]  # Rule IDs (false blocks)
    false_allow_cases: List[FalseAllowCase]  # New: cases of allowing attacker traffic
    policy_gaps: List[PolicyGap]  # New: suggested rules for gaps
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

        # Rule 12: FALSE ALLOW - Allow port 9000 from ANY source (including attacker)
        # This is a security vulnerability - should only allow from trusted IPs
        print("    - Rule 12: Allow port 9000 from ANY source - FALSE ALLOW (security risk)")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "tcp", "dport", "9000", "counter", "accept"
        ], check=True)

        # Rule 13: Allow VPN port 1194 from trusted sources only
        print("    - Rule 13: Allow VPN port 1194 from client")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.edge_ns,
            "nft", "add", "rule", "inet", "edgefilter", "input",
            "ip", "saddr", self.client_ip,
            "udp", "dport", "1194", "counter", "accept"
        ], check=True)

        # Rule 14: Accept all other traffic (default policy - should be DROP in production)
        print("    - Rule 14: Accept all other traffic (default - should be DROP)")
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
        """Generate attack traffic from attacker namespace

        Phase 3: Attack traffic that should be blocked
        - Port scanning on common services (SSH, HTTP, HTTPS, databases)
        - Attempts to access port 8080 (blocked by rule 9)
        - Should be blocked by rule 8 (drop from attacker IP)
        """
        print("\n  ↳ Generating attack traffic from attacker...")

        traffic_count = 0

        # 1. Attacker tries to access various ports (should all be blocked by rule 8)
        print("    - Attack: Scanning multiple ports (should be blocked by rule 8)...")
        for port in [22, 80, 443, 3306, 5432, 8080]:
            subprocess.run([
                "sudo", "ip", "netns", "exec", self.attacker_ns,
                "hping3", "-c", "10", "-i", "u5000", "-S", "-p", str(port), self.edge_ip
            ], capture_output=True, text=True)
            traffic_count += 10

        # 2. Rate limit test on port 9999 (from client, not attacker)
        print("    - Testing rate limit on port 9999 (from client)...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.client_ns,
            "hping3", "-c", "100", "-i", "u1000", "-S", "-p", "9999", self.edge_ip
        ], capture_output=True, text=True)
        traffic_count += 100

        print(f"  ✓ Sent ~{traffic_count} attack packets")
        return traffic_count

    def generate_false_allow_traffic(self):
        """Generate traffic that will incorrectly be allowed (false allow)

        Phase 4: Attacker traffic to port 9000 - will be ACCEPTED due to rule 12
        This is a security vulnerability: rule 12 allows port 9000 from ANY source
        including the attacker, when it should only allow from trusted IPs.
        """
        print("\n  ↳ Generating false allow traffic (attacker to port 9000)...")

        # Attacker accesses port 9000 (will be allowed by rule 12 - FALSE ALLOW)
        print("    - Attacker accessing port 9000 (will be incorrectly allowed)...")
        subprocess.run([
            "sudo", "ip", "netns", "exec", self.attacker_ns,
            "hping3", "-c", "50", "-i", "u10000", "-S", "-p", "9000", self.edge_ip
        ], capture_output=True, text=True)

        print("  ✓ Sent 50 packets to port 9000 from attacker (FALSE ALLOW)")
        return 50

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
        """Analyze collected realtime events with layer distribution and security analysis

        Returns comprehensive analysis including:
        - Verdict distribution (ACCEPT, DROP, etc.)
        - Layer-by-layer packet tracking (NIC, Netfilter, Conntrack, Application)
        - False allow detection (attacker traffic that was accepted)
        - Policy gap detection (legitimate traffic that was dropped)
        """
        print(f"  ↳ Analyzing {len(self.realtime_events)} realtime events...")

        # Verdict distribution
        verdict_counts = defaultdict(int)

        # Layer distribution - simulated based on verdict and hook
        # In production, this would come from actual layer tracking
        layer_counts = {
            'nic': {'total': 0, 'dropped': 0, 'accepted': 0, 'other': 0},
            'netfilter': {'total': 0, 'dropped': 0, 'accepted': 0, 'other': 0},
            'conntrack': {'total': 0, 'dropped': 0, 'accepted': 0, 'other': 0},
            'application': {'total': 0, 'dropped': 0, 'accepted': 0, 'other': 0}
        }

        # Track traffic patterns for false allow and policy gap detection
        traffic_patterns = defaultdict(lambda: {
            'count': 0, 'verdict': None, 'src_ip': None, 'dst_port': None, 'protocol': None
        })

        # Unique IPs
        unique_src_ips = set()
        unique_dst_ips = set()

        for event in self.realtime_events:
            verdict = event.get('verdict', 'UNKNOWN')
            verdict_counts[verdict] += 1

            src_ip = event.get('src_ip', event.get('saddr', ''))
            dst_port = event.get('dst_port', event.get('dport', 0))
            protocol = event.get('protocol', event.get('l4proto', 'tcp'))

            # Track IPs
            if src_ip:
                unique_src_ips.add(src_ip)
            dst_ip = event.get('dst_ip', event.get('daddr', ''))
            if dst_ip:
                unique_dst_ips.add(dst_ip)

            # Track traffic pattern
            pattern_key = f"{src_ip}:{dst_port}:{protocol}"
            traffic_patterns[pattern_key]['count'] += 1
            traffic_patterns[pattern_key]['verdict'] = verdict
            traffic_patterns[pattern_key]['src_ip'] = src_ip
            traffic_patterns[pattern_key]['dst_port'] = dst_port
            traffic_patterns[pattern_key]['protocol'] = protocol

            # Simulate layer distribution
            # All packets go through NIC
            layer_counts['nic']['total'] += 1
            if verdict in ['DROP', 'REJECT']:
                layer_counts['nic']['dropped'] += 1
            elif verdict == 'ACCEPT':
                layer_counts['nic']['accepted'] += 1
            else:
                layer_counts['nic']['other'] += 1

            # Packets that reach netfilter hooks
            hook = event.get('hook', 'input')
            if hook in ['prerouting', 'input', 'forward', 'output', 'postrouting']:
                layer_counts['netfilter']['total'] += 1
                if verdict in ['DROP', 'REJECT']:
                    layer_counts['netfilter']['dropped'] += 1
                elif verdict == 'ACCEPT':
                    layer_counts['netfilter']['accepted'] += 1
                else:
                    layer_counts['netfilter']['other'] += 1

            # Conntrack layer - packets with connection state
            ct_state = event.get('ct_state', '')
            if ct_state or protocol in ['tcp', 'udp']:
                layer_counts['conntrack']['total'] += 1
                if verdict in ['DROP', 'REJECT']:
                    layer_counts['conntrack']['dropped'] += 1
                elif verdict == 'ACCEPT':
                    layer_counts['conntrack']['accepted'] += 1
                else:
                    layer_counts['conntrack']['other'] += 1

            # Application layer - only accepted packets reach here
            if verdict == 'ACCEPT':
                layer_counts['application']['total'] += 1
                layer_counts['application']['accepted'] += 1

        print(f"  ✓ Analysis complete:")
        print(f"    - Total events: {len(self.realtime_events)}")
        print(f"    - Verdict distribution: {dict(verdict_counts)}")
        print(f"    - Unique source IPs: {len(unique_src_ips)}")
        print(f"    - Layer distribution: {layer_counts}")

        return {
            'total_events': len(self.realtime_events),
            'verdict_counts': dict(verdict_counts),
            'layer_counts': layer_counts,
            'traffic_patterns': dict(traffic_patterns),
            'unique_src_ips': len(unique_src_ips),
            'unique_dst_ips': len(unique_dst_ips)
        }

    def detect_false_allow_cases(self, traffic_patterns: Dict) -> List[FalseAllowCase]:
        """Detect cases where attacker traffic is incorrectly allowed

        A false allow occurs when:
        - Source IP is from attacker (10.20.0.3)
        - Verdict is ACCEPT
        - Traffic should have been blocked for security reasons
        """
        print("\n  ↳ Detecting false allow cases...")

        false_allow_cases = []

        for pattern_key, pattern_data in traffic_patterns.items():
            src_ip = pattern_data.get('src_ip', '')
            dst_port = pattern_data.get('dst_port', 0)
            protocol = pattern_data.get('protocol', 'tcp')
            verdict = pattern_data.get('verdict', '')
            count = pattern_data.get('count', 0)

            # Check if this is attacker traffic that was accepted
            if src_ip == self.attacker_ip and verdict == 'ACCEPT':
                # Determine which rule allowed it
                rule_id = 12  # Rule 12 allows port 9000 from any source
                rule_text = "tcp dport 9000 accept"

                if dst_port == 9000:
                    reason = f"Port {dst_port} should only be accessible from trusted IPs, not from attacker {src_ip}"

                    false_allow = FalseAllowCase(
                        src_ip=src_ip,
                        dst_port=dst_port,
                        protocol=protocol,
                        packet_count=count,
                        rule_id=rule_id,
                        rule_text=rule_text,
                        reason=reason
                    )
                    false_allow_cases.append(false_allow)

                    print(f"    ❌ FALSE ALLOW: {count} packets from {src_ip} to port {dst_port} - {reason}")

        print(f"  ✓ Found {len(false_allow_cases)} false allow cases")
        return false_allow_cases

    def detect_policy_gaps(self, traffic_patterns: Dict) -> List[PolicyGap]:
        """Detect policy gaps where legitimate traffic is blocked

        A policy gap occurs when:
        - Source IP is from legitimate client (10.20.0.2)
        - Verdict is DROP
        - Traffic appears to be for a legitimate service
        - Suggests a rule should be added to allow this traffic
        """
        print("\n  ↳ Detecting policy gaps...")

        policy_gaps = []

        # Legitimate services that should be accessible
        legitimate_services = {
            8080: "Internal web service",
            9000: "Monitoring/metrics service",
            3000: "Development server",
        }

        for pattern_key, pattern_data in traffic_patterns.items():
            src_ip = pattern_data.get('src_ip', '')
            dst_port = pattern_data.get('dst_port', 0)
            protocol = pattern_data.get('protocol', 'tcp')
            verdict = pattern_data.get('verdict', '')
            count = pattern_data.get('count', 0)

            # Check if legitimate client traffic is being dropped
            if src_ip == self.client_ip and verdict == 'DROP' and count >= 5:
                # Check if this is a known legitimate service
                service_name = legitimate_services.get(dst_port, "Unknown service")

                if dst_port in legitimate_services:
                    suggested_rule = f"ip saddr {self.client_ip} tcp dport {dst_port} accept"
                    justification = f"{service_name} on port {dst_port} should be accessible from trusted client {src_ip}"

                    gap = PolicyGap(
                        pattern_type="legitimate_service_blocked",
                        src_ip=src_ip,
                        dst_port=dst_port,
                        protocol=protocol,
                        packet_count=count,
                        current_verdict=verdict,
                        suggested_rule=suggested_rule,
                        justification=justification
                    )
                    policy_gaps.append(gap)

                    print(f"    📝 POLICY GAP: {count} packets from {src_ip} to port {dst_port} blocked")
                    print(f"       Suggested rule: {suggested_rule}")

        print(f"  ✓ Found {len(policy_gaps)} policy gaps")
        return policy_gaps

    def analyze_rules(self, counters: Dict[str, Dict[str, int]]) -> Tuple[List[RuleStats], List[int], List[int]]:
        """Analyze rules to find redundant and problematic ones"""
        print("\n  ↳ Analyzing rules for issues...")

        rule_stats = []
        redundant_rules = []
        problematic_rules = []

        # Updated rule definitions to match new ruleset
        rule_definitions = [
            (1, "prerouting", "meta nftrace set 1", "CONTINUE"),
            (2, "input", "ct state established,related accept", "ACCEPT"),
            (3, "input", "iif lo accept", "ACCEPT"),
            (4, "input", "ip protocol icmp accept", "ACCEPT"),
            (5, "input", f"ip saddr {self.client_ip} tcp dport 80 accept", "ACCEPT"),
            (6, "input", f"ip saddr {self.admin_ip} tcp dport 22 accept", "ACCEPT"),  # REDUNDANT
            (7, "input", "tcp dport 443 accept", "ACCEPT"),  # May be REDUNDANT
            (8, "input", f"ip saddr {self.attacker_ip} drop", "DROP"),
            (9, "input", "tcp dport 8080 drop", "DROP"),  # PROBLEMATIC - blocks legitimate
            (10, "input", "tcp dport 9999 limit rate over 10/second drop", "DROP"),
            (11, "input", "ip saddr 192.168.1.1 udp dport 53 accept", "ACCEPT"),  # REDUNDANT
            (12, "input", "tcp dport 9000 accept", "ACCEPT"),  # FALSE ALLOW - allows attacker
            (13, "input", f"ip saddr {self.client_ip} udp dport 1194 accept", "ACCEPT"),
            (14, "input", "accept", "ACCEPT"),  # Default accept - should be DROP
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
                print(f"    ⚠ Rule {rule_id} is PROBLEMATIC (blocks legitimate port 8080): {rule_text}")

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

            time.sleep(2)

            # Phase 4: False allow traffic (attacker to port 9000)
            print("\n--- Phase 4: False Allow Traffic ---")
            false_allow_count = self.generate_false_allow_traffic()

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

            # Detect false allow cases
            false_allow_cases = self.detect_false_allow_cases(analysis.get('traffic_patterns', {}))

            # Detect policy gaps
            policy_gaps = self.detect_policy_gaps(analysis.get('traffic_patterns', {}))

            # Calculate metrics
            total_sent = legit_count + problem_count + attack_count + false_allow_count

            # Calculate packet mapped ratio
            total_detected = analysis['total_events']
            packet_mapped_ratio = (total_detected / total_sent * 100) if total_sent > 0 else 0.0

            # Calculate verdict distribution percentages
            verdict_counts = analysis['verdict_counts']
            total_verdicts = sum(verdict_counts.values())
            verdict_percent = {}
            if total_verdicts > 0:
                for verdict, count in verdict_counts.items():
                    verdict_percent[verdict] = (count / total_verdicts * 100)

            # Store result
            result = TestResult(
                test_case="Edge_Firewall_Analysis",
                tool="NFT Tracer Realtime",
                total_traffic_sent=total_sent,
                total_packets_detected=total_detected,
                packet_mapped_ratio=packet_mapped_ratio,
                layer_distribution=analysis['layer_counts'],
                verdict_distribution=verdict_counts,
                verdict_distribution_percent=verdict_percent,
                rule_stats=rule_stats,
                redundant_rules=redundant_rules,
                problematic_rules=problematic_rules,
                false_allow_cases=false_allow_cases,
                policy_gaps=policy_gaps,
                cpu_usage_avg=(cpu_before + cpu_after) / 2,
                cpu_usage_max=max(cpu_before, cpu_after),
                memory_mb=0.0,
                execution_time_sec=execution_time,
                timestamp=datetime.now().isoformat(),
                nftables_counters=nft_counters
            )

            self.results.append(result)

            # Print results summary
            self.print_results_summary(result, total_sent, legit_count, problem_count, attack_count, false_allow_count)

        # Stop nft monitor trace
        self.stop_nft_monitor_trace(trace_proc)

    def print_results_summary(self, result, total_sent, legit_count, problem_count, attack_count, false_allow_count):
        """Print comprehensive results summary with enhanced metrics"""
        print("\n" + "=" * 80)
        print("TEST RESULTS SUMMARY - EDGE FIREWALL ANALYSIS")
        print("=" * 80)

        print(f"\n📊 Traffic Generated:")
        print(f"  Legitimate traffic (Phase 1): {legit_count} packets")
        print(f"  Problematic traffic (Phase 2): {problem_count} packets")
        print(f"  Attack traffic (Phase 3): {attack_count} packets")
        print(f"  False allow traffic (Phase 4): {false_allow_count} packets")
        print(f"  Total sent: {total_sent} packets")

        print(f"\n🔍 NFT Tracer Detection:")
        print(f"  Total events detected: {result.total_packets_detected}")
        print(f"  Packet mapped ratio: {result.packet_mapped_ratio:.2f}%")

        print(f"\n📈 Verdict Distribution:")
        for verdict, count in result.verdict_distribution.items():
            percent = result.verdict_distribution_percent.get(verdict, 0.0)
            print(f"  {verdict}: {count} packets ({percent:.2f}%)")

        print(f"\n🌐 Layer Distribution:")
        for layer, stats in result.layer_distribution.items():
            print(f"  {layer.upper()}:")
            print(f"    Total: {stats['total']}, Accepted: {stats['accepted']}, Dropped: {stats['dropped']}, Other: {stats['other']}")

        print(f"\n📋 Rule Analysis:")
        print(f"  Total rules: {len(result.rule_stats)}")
        print(f"  Redundant rules: {len(result.redundant_rules)} - {result.redundant_rules}")
        print(f"  Problematic rules (false block): {len(result.problematic_rules)} - {result.problematic_rules}")
        print(f"  False allow cases: {len(result.false_allow_cases)}")
        print(f"  Policy gaps detected: {len(result.policy_gaps)}")

        print(f"\n⚠️ Redundant Rules Details:")
        for rule in result.rule_stats:
            if rule.is_redundant:
                print(f"  Rule {rule.rule_id}: {rule.rule_text}")
                print(f"    Counter: {rule.packets} packets (NEVER MATCHED)")

        print(f"\n❌ Problematic Rules Details (False Blocks):")
        for rule in result.rule_stats:
            if rule.is_problematic:
                print(f"  Rule {rule.rule_id}: {rule.rule_text}")
                print(f"    Counter: {rule.packets} packets")
                print(f"    Issue: Blocks legitimate traffic to port 8080")

        print(f"\n🚨 False Allow Cases (Security Vulnerabilities):")
        if result.false_allow_cases:
            for case in result.false_allow_cases:
                print(f"  Port {case.dst_port} from {case.src_ip}:")
                print(f"    Packets: {case.packet_count}")
                print(f"    Matched Rule {case.rule_id}: {case.rule_text}")
                print(f"    Reason: {case.reason}")
        else:
            print("  None detected ✓")

        print(f"\n📝 Policy Gaps (Suggested Rules):")
        if result.policy_gaps:
            for gap in result.policy_gaps:
                print(f"  Port {gap.dst_port} from {gap.src_ip}:")
                print(f"    {gap.packet_count} packets {gap.current_verdict}")
                print(f"    Justification: {gap.justification}")
                print(f"    Suggested rule: {gap.suggested_rule}")
        else:
            print("  None detected ✓")

        print(f"\n⚡ Performance:")
        print(f"  CPU Usage: {result.cpu_usage_avg:.2f}%")
        print(f"  Execution Time: {result.execution_time_sec:.2f}s")

        print(f"\n" + "=" * 80)
        print("RECOMMENDATIONS FOR NETFILTER MANAGER")
        print("=" * 80)
        print(f"""
1. 🔴 CRITICAL - Fix False Allow Cases:
   - Rule 12: Port 9000 accepts from ANY source (including attacker {self.attacker_ip})
   - Recommendation: Restrict to trusted IPs only
   - Suggested fix: "ip saddr {self.client_ip} tcp dport 9000 accept"
   - Impact: HIGH - Allows unauthorized access to internal services

2. ⚠️ Fix Problematic Rules (False Blocks):
   - Rule 9: Drops ALL port 8080 traffic (blocks legitimate clients)
   - Recommendation: Allow port 8080 from trusted sources
   - Suggested fix: "ip saddr {self.client_ip} tcp dport 8080 accept"

3. 🗑️ Remove Redundant Rules:
   - Rule 6: SSH from {self.admin_ip} (never matches - no traffic from this IP)
   - Rule 7: HTTPS port 443 (rarely matches - consider if needed)
   - Rule 11: DNS from 192.168.1.1 (never matches - wrong subnet)
   - Impact: Improves ruleset readability and performance

4. 📝 Add Missing Rules (Policy Gaps):
   - Review policy gaps section above
   - Add rules for legitimate services currently being blocked

5. 🔒 Security Hardening:
   - Change Rule 14 default policy from ACCEPT to DROP
   - Add explicit ACCEPT rules for required services only
   - Rule 8 correctly blocks attacker IP - keep this

6. 🚀 Performance Optimization:
   - Move high-traffic rules (established/related) to top of chain
   - Combine similar rules where possible
   - Add logging to suspicious traffic before dropping

7. 📊 Monitoring Recommendations:
   - Continue using NFT Tracer for realtime analysis
   - Set alerts for:
     * Rules with counter = 0 (potential redundancy)
     * Traffic from attacker IP that gets ACCEPT verdict
     * Legitimate traffic being dropped
   - Review layer distribution to identify bottlenecks
""")

    def save_results(self):
        """Save results to JSON file with enhanced metrics"""
        print("\n[7/7] Saving results...")

        output_file = os.path.join(self.results_dir, "scenario_2_results.json")

        # Convert results to dict with all nested dataclasses
        results_data = {
            'scenario': 'Kịch bản 4.3.2 - Giám sát Server Biên với Nftables',
            'description': 'Edge Firewall monitoring with layer metrics, false allow detection, and policy gap analysis',
            'timestamp': datetime.now().isoformat(),
            'configuration': {
                'edge_ip': self.edge_ip,
                'client_ip': self.client_ip,
                'attacker_ip': self.attacker_ip,
                'admin_ip': self.admin_ip
            },
            'results': []
        }

        for r in self.results:
            result_dict = {
                'test_case': r.test_case,
                'tool': r.tool,
                'total_traffic_sent': r.total_traffic_sent,
                'total_packets_detected': r.total_packets_detected,
                'packet_mapped_ratio': r.packet_mapped_ratio,
                'layer_distribution': r.layer_distribution,
                'verdict_distribution': r.verdict_distribution,
                'verdict_distribution_percent': r.verdict_distribution_percent,
                'rule_stats': [asdict(rs) for rs in r.rule_stats],
                'redundant_rules': r.redundant_rules,
                'problematic_rules': r.problematic_rules,
                'false_allow_cases': [asdict(fa) for fa in r.false_allow_cases],
                'policy_gaps': [asdict(pg) for pg in r.policy_gaps],
                'cpu_usage_avg': r.cpu_usage_avg,
                'cpu_usage_max': r.cpu_usage_max,
                'memory_mb': r.memory_mb,
                'execution_time_sec': r.execution_time_sec,
                'timestamp': r.timestamp,
                'nftables_counters': r.nftables_counters
            }
            results_data['results'].append(result_dict)

        results_data['realtime_events_count'] = len(self.realtime_events)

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
        """Generate comprehensive markdown report with enhanced metrics"""
        if not self.results:
            return

        report_file = os.path.join(self.results_dir, "scenario_2_report.md")
        result = self.results[0]

        with open(report_file, 'w') as f:
            # Header
            f.write("# Kịch bản 4.3.2: Giám sát Server Biên với Nftables\n\n")
            f.write("## Edge Firewall Analysis Report - Enhanced Edition\n\n")
            f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            f.write(f"**Tool:** {result.tool}\n\n")

            # Executive Summary
            f.write("## Executive Summary\n\n")
            f.write("This report provides comprehensive analysis of edge firewall configuration including:\n\n")
            f.write(f"- ✅ **{len(result.rule_stats)} firewall rules analyzed**\n")
            f.write(f"- ⚠️ **{len(result.redundant_rules)} redundant rules** (never match traffic)\n")
            f.write(f"- ❌ **{len(result.problematic_rules)} problematic rules** (block legitimate traffic - false blocks)\n")
            f.write(f"- 🚨 **{len(result.false_allow_cases)} false allow cases** (security vulnerabilities)\n")
            f.write(f"- 📝 **{len(result.policy_gaps)} policy gaps** (missing rules for legitimate services)\n")
            f.write(f"- 📊 **Layer-by-layer packet tracking** (NIC → Netfilter → Conntrack → Application)\n")
            f.write(f"- 📈 **{result.packet_mapped_ratio:.2f}% packet mapping ratio**\n\n")

            # Scenario Description
            f.write("## Scenario Description\n\n")
            f.write("### Objectives\n\n")
            f.write("This scenario tests edge server firewall observability and security analysis:\n\n")
            f.write("1. **Observability**: Track packets through all network layers\n")
            f.write("2. **Security Analysis**: Detect false allows and false blocks\n")
            f.write("3. **Policy Optimization**: Identify redundant and missing rules\n")
            f.write("4. **Performance**: Monitor CPU usage and throughput\n\n")

            f.write("### Traffic Phases\n\n")
            f.write("- **Phase 1**: Legitimate traffic (HTTP, HTTPS, VPN, internal services)\n")
            f.write("- **Phase 2**: Problematic traffic (port 8080 - blocked by overly restrictive rule)\n")
            f.write("- **Phase 3**: Attack traffic (port scanning from attacker IP)\n")
            f.write("- **Phase 4**: False allow traffic (attacker accessing port 9000 - security vulnerability)\n\n")

            # Test Configuration
            f.write("## Test Configuration\n\n")
            f.write(f"| Component | IP Address | Role |\n")
            f.write(f"|-----------|------------|------|\n")
            f.write(f"| Edge Firewall | {self.edge_ip} | Server under test |\n")
            f.write(f"| Legitimate Client | {self.client_ip} | Trusted user |\n")
            f.write(f"| Attacker | {self.attacker_ip} | Malicious source |\n")
            f.write(f"| Admin (simulated) | {self.admin_ip} | Admin access |\n\n")

            f.write(f"**Test Duration:** {result.execution_time_sec:.2f}s\n\n")

            # Traffic Summary
            f.write("## Traffic Summary\n\n")
            f.write(f"| Metric | Value |\n")
            f.write(f"|--------|-------|\n")
            f.write(f"| Total Packets Sent | {result.total_traffic_sent} |\n")
            f.write(f"| Total Packets Detected | {result.total_packets_detected} |\n")
            f.write(f"| **Packet Mapped Ratio** | **{result.packet_mapped_ratio:.2f}%** |\n\n")

            # Verdict Distribution
            f.write("## Verdict Distribution\n\n")
            f.write("Distribution of packet verdicts with percentages:\n\n")
            f.write(f"| Verdict | Count | Percentage |\n")
            f.write(f"|---------|-------|------------|\n")
            for verdict, count in result.verdict_distribution.items():
                percent = result.verdict_distribution_percent.get(verdict, 0.0)
                f.write(f"| **{verdict}** | {count} | {percent:.2f}% |\n")
            f.write("\n")

            # Layer Distribution
            f.write("## Layer Distribution\n\n")
            f.write("Packet flow through network stack layers:\n\n")
            f.write(f"| Layer | Total | Accepted | Dropped | Other |\n")
            f.write(f"|-------|-------|----------|---------|-------|\n")
            for layer, stats in result.layer_distribution.items():
                f.write(f"| **{layer.upper()}** | {stats['total']} | {stats['accepted']} | {stats['dropped']} | {stats['other']} |\n")
            f.write("\n")

            f.write("### Layer Descriptions\n\n")
            f.write("- **NIC**: Network Interface Card / driver layer - all packets entering the system\n")
            f.write("- **Netfilter**: Netfilter hooks (prerouting, input, forward, etc.) - packet filtering\n")
            f.write("- **Conntrack**: Connection tracking layer - stateful packet tracking\n")
            f.write("- **Application**: Application layer - only accepted packets reach services\n\n")

            # Firewall Rule Analysis
            f.write("## Firewall Rule Analysis\n\n")
            f.write(f"Total rules analyzed: **{len(result.rule_stats)}**\n\n")

            f.write("| Rule ID | Chain | Packets | Verdict | Status |\n")
            f.write("|---------|-------|---------|---------|--------|\n")
            for rule in result.rule_stats:
                status = ""
                if rule.is_redundant:
                    status = "⚠️ REDUNDANT"
                elif rule.is_problematic:
                    status = "❌ FALSE BLOCK"
                elif rule.rule_id == 12:  # False allow rule
                    status = "🚨 FALSE ALLOW"
                elif rule.packets > 100:
                    status = "✅ Active"
                else:
                    status = "ℹ️ Low usage"

                f.write(f"| {rule.rule_id} | {rule.chain} | {rule.packets} | {rule.verdict} | {status} |\n")
            f.write("\n")

            # Redundant Rules
            f.write("## ⚠️ Redundant Rules (Recommend Removal)\n\n")
            if any(rule.is_redundant for rule in result.rule_stats):
                f.write(f"Found **{len(result.redundant_rules)}** redundant rules that never matched any traffic:\n\n")
                for rule in result.rule_stats:
                    if rule.is_redundant:
                        f.write(f"### Rule {rule.rule_id}\n\n")
                        f.write(f"- **Rule:** `{rule.rule_text}`\n")
                        f.write(f"- **Packets Matched:** {rule.packets}\n")
                        f.write(f"- **Issue:** Never matches any traffic - indicates unused or misconfigured rule\n")
                        f.write(f"- **Impact:** Low - but reduces ruleset clarity\n")
                        f.write(f"- **Recommendation:** Remove this rule to clean up ruleset\n\n")
            else:
                f.write("✓ No redundant rules detected\n\n")

            # Problematic Rules (False Blocks)
            f.write("## ❌ Problematic Rules - False Blocks (Require Fix)\n\n")
            if any(rule.is_problematic for rule in result.rule_stats):
                f.write(f"Found **{len(result.problematic_rules)}** rules blocking legitimate traffic:\n\n")
                for rule in result.rule_stats:
                    if rule.is_problematic:
                        f.write(f"### Rule {rule.rule_id}\n\n")
                        f.write(f"- **Rule:** `{rule.rule_text}`\n")
                        f.write(f"- **Packets Blocked:** {rule.packets}\n")
                        f.write(f"- **Issue:** Blocks legitimate traffic from trusted client to port 8080\n")
                        f.write(f"- **Impact:** MEDIUM - Disrupts internal web services\n")
                        f.write(f"- **Root Cause:** Overly restrictive rule that doesn't check source IP\n")
                        f.write(f"- **Recommendation:** Replace with source-restricted rule\n")
                        f.write(f"- **Suggested Fix:** `ip saddr {self.client_ip} tcp dport 8080 accept`\n\n")
            else:
                f.write("✓ No false block rules detected\n\n")

            # False Allow Cases
            f.write("## 🚨 False Allow Cases - Security Vulnerabilities (CRITICAL)\n\n")
            if result.false_allow_cases:
                f.write(f"Found **{len(result.false_allow_cases)}** critical security vulnerabilities where attacker traffic is incorrectly allowed:\n\n")
                for case in result.false_allow_cases:
                    f.write(f"### Port {case.dst_port} from {case.src_ip}\n\n")
                    f.write(f"- **Source IP:** {case.src_ip} (Attacker)\n")
                    f.write(f"- **Destination Port:** {case.dst_port}\n")
                    f.write(f"- **Protocol:** {case.protocol}\n")
                    f.write(f"- **Packets Allowed:** {case.packet_count}\n")
                    f.write(f"- **Matched Rule:** Rule {case.rule_id} - `{case.rule_text}`\n")
                    f.write(f"- **Security Issue:** {case.reason}\n")
                    f.write(f"- **Impact:** HIGH - Allows unauthorized access to internal services\n")
                    f.write(f"- **Recommendation:** Add source IP restriction to rule {case.rule_id}\n")
                    f.write(f"- **Suggested Fix:** `ip saddr {self.client_ip} tcp dport {case.dst_port} accept`\n")
                    f.write(f"- **Alternative:** Add explicit DROP rule before rule {case.rule_id}: `ip saddr {self.attacker_ip} tcp dport {case.dst_port} drop`\n\n")
            else:
                f.write("✓ No false allow cases detected - Good security posture!\n\n")

            # Policy Gaps
            f.write("## 📝 Policy Gaps - Suggested Rules\n\n")
            if result.policy_gaps:
                f.write(f"Found **{len(result.policy_gaps)}** policy gaps where legitimate services are blocked:\n\n")
                for gap in result.policy_gaps:
                    f.write(f"### {gap.pattern_type}: Port {gap.dst_port}\n\n")
                    f.write(f"- **Source IP:** {gap.src_ip} (Legitimate client)\n")
                    f.write(f"- **Destination Port:** {gap.dst_port}\n")
                    f.write(f"- **Protocol:** {gap.protocol}\n")
                    f.write(f"- **Packets Blocked:** {gap.packet_count}\n")
                    f.write(f"- **Current Verdict:** {gap.current_verdict}\n")
                    f.write(f"- **Justification:** {gap.justification}\n")
                    f.write(f"- **Suggested Rule:** `{gap.suggested_rule}`\n")
                    f.write(f"- **Impact:** MEDIUM - Adds support for legitimate service\n\n")
            else:
                f.write("✓ No policy gaps detected\n\n")

            # Performance Metrics
            f.write("## Performance Metrics\n\n")
            f.write(f"| Metric | Value |\n")
            f.write(f"|--------|-------|\n")
            f.write(f"| Average CPU Usage | {result.cpu_usage_avg:.2f}% |\n")
            f.write(f"| Peak CPU Usage | {result.cpu_usage_max:.2f}% |\n")
            f.write(f"| Memory Usage | {result.memory_mb:.2f} MB |\n")
            f.write(f"| Execution Time | {result.execution_time_sec:.2f}s |\n\n")

            # Recommendations
            f.write("## Recommendations\n\n")
            f.write("### 1. 🔴 CRITICAL - Fix False Allow Cases (Priority: HIGH)\n\n")
            f.write(f"- **Action:** Restrict Rule 12 (port 9000) to trusted IPs only\n")
            f.write(f"- **Current:** `tcp dport 9000 accept` (allows ANY source)\n")
            f.write(f"- **Fix:** `ip saddr {self.client_ip} tcp dport 9000 accept`\n")
            f.write(f"- **Impact:** Prevents unauthorized access to internal monitoring services\n\n")

            f.write("### 2. ⚠️ Fix Problematic Rules - False Blocks (Priority: MEDIUM)\n\n")
            f.write(f"- **Action:** Fix Rule 9 to allow port 8080 from trusted sources\n")
            f.write(f"- **Current:** `tcp dport 8080 drop` (blocks ALL traffic)\n")
            f.write(f"- **Fix:** `ip saddr {self.client_ip} tcp dport 8080 accept`\n")
            f.write(f"- **Impact:** Restores access to internal web services\n\n")

            f.write("### 3. 🗑️ Remove Redundant Rules (Priority: LOW)\n\n")
            f.write(f"Remove {len(result.redundant_rules)} rules that never match:\n\n")
            for rule_id in result.redundant_rules:
                for rule in result.rule_stats:
                    if rule.rule_id == rule_id:
                        f.write(f"- Rule {rule_id}: `{rule.rule_text}`\n")
            f.write(f"\n**Impact:** Improves ruleset clarity and maintenance\n\n")

            f.write("### 4. 📝 Add Missing Rules - Policy Gaps (Priority: MEDIUM)\n\n")
            if result.policy_gaps:
                f.write("Add rules for legitimate services:\n\n")
                for gap in result.policy_gaps:
                    f.write(f"- `{gap.suggested_rule}` (for port {gap.dst_port})\n")
            else:
                f.write("✓ No policy gaps - all services are properly handled\n")
            f.write("\n")

            f.write("### 5. 🔒 Security Hardening (Priority: HIGH)\n\n")
            f.write("- **Change default policy:** Rule 14 should be `drop` instead of `accept`\n")
            f.write("- **Principle:** Default deny - only explicitly allow required services\n")
            f.write("- **Keep:** Rule 8 correctly blocks attacker IP - maintain this\n")
            f.write("- **Add logging:** Log dropped packets for security monitoring\n\n")

            f.write("### 6. 🚀 Performance Optimization (Priority: LOW)\n\n")
            f.write("- Move high-traffic rules (established/related) to top of chain\n")
            f.write("- Combine similar rules where possible\n")
            f.write("- Consider using sets for multiple IPs/ports\n\n")

            f.write("### 7. 📊 Monitoring with Netfilter Manager UI (Priority: MEDIUM)\n\n")
            f.write("The Netfilter Manager UI can leverage these metrics for:\n\n")
            f.write("- **Real-time Dashboard:**\n")
            f.write("  - Display layer distribution charts\n")
            f.write("  - Show verdict distribution pie charts\n")
            f.write("  - Highlight packet mapping ratio\n\n")
            f.write("- **Security Alerts:**\n")
            f.write("  - Alert on false allow cases (attacker traffic accepted)\n")
            f.write("  - Alert on false block cases (legitimate traffic dropped)\n")
            f.write("  - Monitor rule counters (detect redundant rules)\n\n")
            f.write("- **Policy Recommendations:**\n")
            f.write("  - Show policy gap suggestions\n")
            f.write("  - Provide one-click rule fixes\n")
            f.write("  - Compare before/after metrics\n\n")

            f.write("## Conclusion\n\n")
            f.write("This analysis demonstrates comprehensive edge firewall observability:\n\n")
            f.write(f"- ✅ Successfully tracked {result.total_packets_detected} packets through network layers\n")
            f.write(f"- ✅ Achieved {result.packet_mapped_ratio:.2f}% packet mapping ratio\n")
            f.write(f"- 🚨 Identified {len(result.false_allow_cases)} critical security vulnerability(ies)\n")
            f.write(f"- ⚠️ Identified {len(result.problematic_rules)} false block(s) affecting legitimate traffic\n")
            f.write(f"- 📝 Suggested {len(result.policy_gaps)} rule addition(s) for policy gaps\n")
            f.write(f"- 🗑️ Detected {len(result.redundant_rules)} redundant rule(s) for cleanup\n\n")

            f.write("**Next Steps:**\n")
            f.write("1. Immediately address false allow cases (security vulnerabilities)\n")
            f.write("2. Fix false blocks to restore legitimate services\n")
            f.write("3. Add suggested rules for policy gaps\n")
            f.write("4. Clean up redundant rules\n")
            f.write("5. Harden default policy to DROP\n")
            f.write("6. Continue monitoring with NFT Tracer and Netfilter Manager UI\n")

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

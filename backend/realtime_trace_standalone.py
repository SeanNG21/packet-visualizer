#!/usr/bin/env python3
"""
Standalone Realtime Tracer - For verbose terminal logging
Usage: sudo python3 realtime_trace_standalone.py -v
"""

import os
import sys
import time
import socket
import struct
import argparse
import signal
from datetime import datetime
from bcc import BPF
import ctypes as ct

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(__file__))

# Constants
HOOK_MAP = {
    0: "PRE_ROUTING",
    1: "LOCAL_IN",
    2: "FORWARD",
    3: "LOCAL_OUT",
    4: "POST_ROUTING",
    255: "UNKNOWN"
}

VERDICT_MAP = {
    0: "DROP",
    1: "ACCEPT",
    2: "STOLEN",
    3: "QUEUE",
    4: "REPEAT",
    5: "STOP",
    10: "CONTINUE",
    11: "RETURN",
    12: "JUMP",
    13: "GOTO",
    14: "BREAK",
    255: "UNKNOWN"
}

PROTO_MAP = {
    1: "ICMP",
    2: "IGMP",
    4: "IPIP",      # IP-in-IP encapsulation
    6: "TCP",
    17: "UDP",
    41: "IPv6",     # IPv6 encapsulation
    47: "GRE",      # Generic Routing Encapsulation
    50: "ESP",      # Encapsulating Security Payload
    51: "AH",       # Authentication Header
    58: "ICMPv6",
    132: "SCTP"
}

# Event type map
EVENT_TYPE_MAP = {
    0: "FUNC_CALL",
    1: "NFT_CHAIN",
    2: "NFT_RULE",
    3: "NF_VERDICT",
    10: "GRO_IN",
    11: "TC_IN",
    12: "TC_VERDICT",
    13: "NAT_PRE_IN",
    14: "NAT_PRE_VERDICT",
    15: "CT_IN",
    16: "CT_VERDICT",
    17: "ROUTE_IN",
    18: "ROUTE_VERDICT",
    19: "TCP_IN",
    20: "TCP_DROP",
    21: "UDP_IN",
    22: "UDP_DROP",
    23: "SOCK_TCP_IN",
    24: "SOCK_UDP_IN",
    25: "SOCK_DROP"
}

# Function to layer mapping
FUNCTION_TO_LAYER = {
    'dev_gro_receive': 'GRO',
    'tcf_classify': 'TC Ingress',
    'nf_conntrack_in': 'Conntrack',
    'ip_route_input_noref': 'Routing Decision',
    'tcp_v4_rcv': 'TCP/UDP',
    'tcp_v4_send_reset': 'TCP/UDP',
    '__udp4_lib_rcv': 'TCP/UDP',
    'tcp_queue_rcv': 'Socket',
    'udp_queue_rcv_skb': 'Socket',
    'nft_do_chain': 'Netfilter',
    'nft_immediate_eval': 'Netfilter',
    'nf_hook_slow': 'Netfilter',
}

# Event type to layer mapping (for verdict events)
EVENT_TYPE_TO_LAYER = {
    10: 'GRO',              # GRO_IN
    11: 'TC Ingress',       # TC_IN
    12: 'TC Ingress',       # TC_VERDICT
    13: 'NAT PREROUTING',   # NAT_PRE_IN
    14: 'NAT PREROUTING',   # NAT_PRE_VERDICT
    15: 'Conntrack',        # CT_IN
    16: 'Conntrack',        # CT_VERDICT
    17: 'Routing Decision', # ROUTE_IN
    18: 'Routing Decision', # ROUTE_VERDICT
    19: 'TCP/UDP',          # TCP_IN
    20: 'TCP/UDP',          # TCP_DROP
    21: 'TCP/UDP',          # UDP_IN
    22: 'TCP/UDP',          # UDP_DROP
    23: 'Socket',           # SOCK_TCP_IN
    24: 'Socket',           # SOCK_UDP_IN
    25: 'Socket',           # SOCK_DROP
    1: 'Netfilter',         # NFT_CHAIN
    2: 'Netfilter',         # NFT_RULE
    3: 'Netfilter',         # NF_VERDICT
}

def format_ip(ip_int: int) -> str:
    """Format IP address from integer"""
    if ip_int == 0:
        return "0.0.0.0"
    try:
        return socket.inet_ntoa(struct.pack('<I', ip_int))
    except:
        return "0.0.0.0"

def get_layer_from_function(func_name: str) -> str:
    """Get layer name from function"""
    return FUNCTION_TO_LAYER.get(func_name, "UNKNOWN")

class VerboseTracer:
    """Standalone tracer with verbose terminal output"""

    def __init__(self, verbose=False):
        self.verbose = verbose
        self.bpf = None
        self.running = False
        self.event_count = 0
        self.start_time = time.time()

    def load_bpf(self):
        """Load eBPF program"""
        bpf_path = os.path.join(os.path.dirname(__file__), "ebpf", "full_tracer.bpf.c")

        if not os.path.exists(bpf_path):
            print(f"[!] BPF code not found at: {bpf_path}")
            return False

        print(f"[*] Loading BPF code from: {bpf_path}")

        try:
            self.bpf = BPF(src_file=bpf_path)
            print("[✓] BPF code loaded successfully")
            return True
        except Exception as e:
            print(f"[!] Failed to load BPF code: {e}")
            return False

    def handle_event(self, cpu, data, size):
        """Handle event from eBPF perf buffer with verbose logging"""
        try:
            class TraceEvent(ct.Structure):
                _fields_ = [
                    ("timestamp", ct.c_uint64),
                    ("skb_addr", ct.c_uint64),
                    ("cpu_id", ct.c_uint32),
                    ("pid", ct.c_uint32),
                    ("event_type", ct.c_uint8),
                    ("hook", ct.c_uint8),
                    ("pf", ct.c_uint8),
                    ("protocol", ct.c_uint8),
                    ("src_ip", ct.c_uint32),
                    ("dst_ip", ct.c_uint32),
                    ("src_port", ct.c_uint16),
                    ("dst_port", ct.c_uint16),
                    ("length", ct.c_uint32),
                    ("chain_addr", ct.c_uint64),
                    ("expr_addr", ct.c_uint64),
                    ("chain_depth", ct.c_uint8),
                    ("rule_seq", ct.c_uint16),
                    ("rule_handle", ct.c_uint64),
                    ("verdict_raw", ct.c_int32),
                    ("verdict", ct.c_uint32),
                    ("queue_num", ct.c_uint16),
                    ("has_queue_bypass", ct.c_uint8),
                    ("error_code", ct.c_uint8),
                    ("func_ip", ct.c_uint64),
                    ("function_name", ct.c_char * 64),
                    ("comm", ct.c_char * 16),
                    ("trace_type", ct.c_uint8),
                ]

            event = ct.cast(data, ct.POINTER(TraceEvent)).contents

            # FILTER: Skip events with no SKB address (noise from NFT_CHAIN/NF_VERDICT)
            if event.skb_addr == 0:
                return

            # FILTER: Skip events with all-zero packet data (invalid/incomplete extraction)
            if event.protocol == 0 and event.src_ip == 0 and event.dst_ip == 0:
                return

            self.event_count += 1

            # Resolve function name
            func_name = event.function_name.decode('utf-8', errors='ignore').strip('\x00')
            if not func_name and event.func_ip != 0:
                try:
                    sym = self.bpf.ksym(event.func_ip)
                    if sym:
                        func_name = sym.decode('utf-8', errors='ignore')
                    else:
                        func_name = f"func_{hex(event.func_ip)}"
                except:
                    func_name = f"func_{hex(event.func_ip)}"

            if not func_name:
                func_name = "unknown"

            # Get layer from event type first (for verdict events), fallback to function
            layer = EVENT_TYPE_TO_LAYER.get(event.event_type, get_layer_from_function(func_name))
            hook_name = HOOK_MAP.get(event.hook, "UNKNOWN")
            proto_name = PROTO_MAP.get(event.protocol, f"P{event.protocol}")
            verdict_name = VERDICT_MAP.get(event.verdict, "UNKNOWN")
            event_type_name = EVENT_TYPE_MAP.get(event.event_type, f"TYPE_{event.event_type}")

            # Format timestamp
            now = datetime.now()
            timestamp_str = now.strftime("[%H:%M:%S.%f")[:-3] + "]"

            # Format event output
            if self.verbose:
                src_ip = format_ip(event.src_ip)
                dst_ip = format_ip(event.dst_ip)

                # Color codes
                RESET = "\033[0m"
                BOLD = "\033[1m"
                GREEN = "\033[92m"
                YELLOW = "\033[93m"
                RED = "\033[91m"
                CYAN = "\033[96m"
                BLUE = "\033[94m"
                MAGENTA = "\033[95m"

                # Color based on event type
                if "DROP" in event_type_name or event.verdict == 0:
                    color = RED
                elif "ACCEPT" in verdict_name:
                    color = GREEN
                else:
                    color = CYAN

                # Build output line
                output_parts = []
                output_parts.append(f"{BOLD}{timestamp_str}{RESET}")
                output_parts.append(f"{color}{event_type_name:18}{RESET}")
                output_parts.append(f"SKB:{CYAN}{hex(event.skb_addr)[-12:]}{RESET}")
                output_parts.append(f"{proto_name:5}")
                output_parts.append(f"{src_ip:15}:{event.src_port:<5}")
                output_parts.append("→")
                output_parts.append(f"{dst_ip:15}:{event.dst_port:<5}")
                output_parts.append(f"Len:{event.length:5}")

                if func_name != "unknown":
                    output_parts.append(f"{YELLOW}{func_name:30}{RESET}")

                if layer != "UNKNOWN":
                    output_parts.append(f"[{BLUE}{layer}{RESET}]")

                if event.verdict != 255:
                    if event.verdict == 0:
                        output_parts.append(f"{RED}DROP{RESET}")
                    elif event.verdict == 1:
                        output_parts.append(f"{GREEN}ACCEPT{RESET}")
                    else:
                        output_parts.append(f"{MAGENTA}{verdict_name}{RESET}")

                if event.rule_handle > 0:
                    output_parts.append(f"Rule:{event.rule_handle}")

                print(" | ".join(output_parts))
            else:
                # Compact output
                print(f"{timestamp_str} {event_type_name:15} | {proto_name:5} | {func_name:30} | [{layer}]")

        except Exception as e:
            print(f"[!] Error handling event: {e}")

    def start(self):
        """Start tracing"""
        if not self.load_bpf():
            return False

        # Open perf buffer
        self.bpf["events"].open_perf_buffer(
            self.handle_event,
            page_cnt=512
        )

        self.running = True
        self.start_time = time.time()

        print("[✓] Realtime tracer started - Press Ctrl+C to stop")
        print("=" * 150)

        if self.verbose:
            print(f"{'TIMESTAMP':<20} | {'EVENT TYPE':<18} | {'SKB':<15} | {'PROTO':<5} | {'SOURCE':<21} | {'→':<3} | {'DESTINATION':<21} | {'LEN':<8} | {'FUNCTION':<30} | {'LAYER':<20} | {'VERDICT'}")
            print("=" * 150)
        else:
            print(f"{'TIMESTAMP':<20} | {'EVENT TYPE':<15} | {'PROTO':<5} | {'FUNCTION':<30} | {'LAYER'}")
            print("=" * 150)

        try:
            while self.running:
                self.bpf.perf_buffer_poll(timeout=10)
        except KeyboardInterrupt:
            print("\n[*] Stopping tracer...")
            self.stop()

        return True

    def stop(self):
        """Stop tracing"""
        self.running = False

        duration = time.time() - self.start_time
        print("\n" + "=" * 150)
        print(f"[✓] Tracer stopped")
        print(f"[*] Total events: {self.event_count}")
        print(f"[*] Duration: {duration:.2f}s")
        print(f"[*] Events/sec: {self.event_count / max(duration, 1):.2f}")

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='Standalone Realtime Packet Tracer')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Enable verbose output with full packet details')

    args = parser.parse_args()

    # Check if running as root
    if os.geteuid() != 0:
        print("[!] This script must be run as root (use sudo)")
        sys.exit(1)

    tracer = VerboseTracer(verbose=args.verbose)

    # Handle Ctrl+C gracefully
    def signal_handler(sig, frame):
        print("\n[*] Interrupt received, stopping...")
        tracer.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    tracer.start()

if __name__ == "__main__":
    main()

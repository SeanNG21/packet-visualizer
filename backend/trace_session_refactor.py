#!/usr/bin/env python3
"""
TraceSession Refactor - New _handle_full_event using SessionEngine

This file contains the NEW version of _handle_full_event that:
1. Converts BPF event to UnifiedEvent
2. Feeds to session_engine.process_unified_event()
3. Session engine handles ALL counting logic via SessionStatsTracker
4. Event is automatically logged to file for offline replay

Copy this method to replace the old _handle_full_event in app.py TraceSession class.
"""

import ctypes as ct
import time
from typing import Optional

# These imports should already be in app.py
# from unified_event import UnifiedEvent
# from pipeline_model import (
#     FUNCTION_TO_LAYER, EVENT_TYPE_TO_LAYER, HOOK_MAP, VERDICT_MAP,
#     refine_layer_by_hook, detect_packet_direction,
#     EVENT_TYPE_FUNCTION_CALL, EVENT_TYPE_NFT_CHAIN, EVENT_TYPE_NFT_RULE, EVENT_TYPE_NF_VERDICT,
#     EVENT_TYPE_TC_VERDICT, EVENT_TYPE_NAT_PRE_VERDICT, EVENT_TYPE_CT_VERDICT,
#     EVENT_TYPE_ROUTE_VERDICT, EVENT_TYPE_TCP_DROP, EVENT_TYPE_UDP_DROP, EVENT_TYPE_SOCK_DROP,
#     ... (all other event types)
# )


def _handle_full_event_NEW(self, cpu, data, size):
    """
    NEW: Unified event handler for full mode.

    This replaces the old _handle_full_event with session_engine-based approach.

    Key changes:
    - Converts BPF event → UnifiedEvent
    - Feeds to session_engine (single source of truth)
    - Session engine handles:
      * Event logging (JSONL file)
      * Stats counting (via SessionStatsTracker)
    - NO MORE separate counting logic here!
    """

    # Define BPF event structure (same as before)
    class FullEvent(ct.Structure):
        _fields_ = [
            ("timestamp", ct.c_ulonglong), ("skb_addr", ct.c_ulonglong),
            ("cpu_id", ct.c_uint), ("pid", ct.c_uint),
            ("event_type", ct.c_ubyte), ("hook", ct.c_ubyte),
            ("pf", ct.c_ubyte), ("protocol", ct.c_ubyte),
            ("src_ip", ct.c_uint), ("dst_ip", ct.c_uint),
            ("src_port", ct.c_ushort), ("dst_port", ct.c_ushort),
            ("length", ct.c_uint), ("chain_addr", ct.c_ulonglong),
            ("expr_addr", ct.c_ulonglong), ("chain_depth", ct.c_ubyte),
            ("rule_seq", ct.c_ushort), ("rule_handle", ct.c_ulonglong),
            ("verdict_raw", ct.c_int), ("verdict", ct.c_uint),
            ("queue_num", ct.c_ushort), ("has_queue_bypass", ct.c_ubyte),
            ("error_code", ct.c_ubyte),
            ("func_ip", ct.c_ulonglong), ("function_name", ct.c_char * 64),
            ("comm", ct.c_char * 16), ("trace_type", ct.c_ubyte),
        ]

    event = ct.cast(data, ct.POINTER(FullEvent)).contents

    # Basic validation
    skb_addr = event.skb_addr if event.skb_addr != 0 else event.chain_addr
    if skb_addr == 0:
        return

    # ===== STEP 1: Resolve event metadata (func_name, layer, direction, verdict_name) =====
    func_name = "unknown"
    layer = "Unknown"
    direction = "Unknown"
    verdict_name = VERDICT_MAP.get(event.verdict, "UNKNOWN")
    hook_name = HOOK_MAP.get(event.hook, "UNKNOWN")
    trace_type = None

    if event.event_type == EVENT_TYPE_FUNCTION_CALL:
        # Resolve function name
        func_name = kallsyms.lookup(event.func_ip) if 'kallsyms' in dir() else None
        if not func_name:
            func_name = event.function_name.decode('utf-8', errors='ignore').strip()
        if not func_name:
            func_name = f"unknown_{hex(event.func_ip)}"

        # Get layer and direction
        if func_name in FUNCTION_TO_LAYER:
            base_layer = FUNCTION_TO_LAYER[func_name]
            layer = refine_layer_by_hook(func_name, base_layer, event.hook)
            direction = detect_packet_direction(func_name, layer, event.hook)

        # Function calls don't have verdicts
        verdict_name = "UNKNOWN"

    elif event.event_type in [EVENT_TYPE_NFT_CHAIN, EVENT_TYPE_NFT_RULE, EVENT_TYPE_NF_VERDICT]:
        # NFT events
        func_name = "nft_do_chain" if event.event_type in [EVENT_TYPE_NFT_CHAIN, EVENT_TYPE_NFT_RULE] else "nf_hook_slow"

        # Map hook to Netfilter layer
        hook_layer_map = {
            0: 'Netfilter PREROUTING',
            1: 'Netfilter INPUT',
            2: 'Netfilter FORWARD',
            3: 'Netfilter OUTPUT',
            4: 'Netfilter POSTROUTING',
        }
        layer = hook_layer_map.get(event.hook, 'Netfilter')

        # Direction from hook
        if event.hook in [0, 1, 2]:
            direction = 'Inbound'
        elif event.hook in [3, 4]:
            direction = 'Outbound'

        # Trace type for NFT events
        trace_type_map = {
            EVENT_TYPE_NFT_CHAIN: "chain_exit",
            EVENT_TYPE_NFT_RULE: "rule_eval",
            EVENT_TYPE_NF_VERDICT: "hook_exit"
        }
        trace_type = trace_type_map.get(event.event_type)

    elif event.event_type >= 10 and event.event_type <= 25:
        # Layer-specific events (GRO, TC, NAT, CT, ROUTE, TCP, UDP, SOCK)
        layer = EVENT_TYPE_TO_LAYER.get(event.event_type, 'Unknown')

        # Resolve function name from event type
        event_type_func_map = {
            EVENT_TYPE_GRO_IN: 'dev_gro_receive',
            EVENT_TYPE_TC_IN: 'tcf_classify',
            EVENT_TYPE_TC_VERDICT: 'tcf_classify',
            EVENT_TYPE_NAT_PRE_IN: 'nf_conntrack_in',
            EVENT_TYPE_NAT_PRE_VERDICT: 'nf_conntrack_in',
            EVENT_TYPE_CT_IN: 'nf_conntrack_in',
            EVENT_TYPE_CT_VERDICT: 'nf_conntrack_in',
            EVENT_TYPE_ROUTE_IN: 'ip_route_input_noref',
            EVENT_TYPE_ROUTE_VERDICT: 'ip_route_input_noref',
            EVENT_TYPE_TCP_IN: 'tcp_v4_rcv',
            EVENT_TYPE_TCP_DROP: 'tcp_v4_send_reset',
            EVENT_TYPE_UDP_IN: '__udp4_lib_rcv',
            EVENT_TYPE_UDP_DROP: '__udp4_lib_rcv',
            EVENT_TYPE_SOCK_TCP_IN: 'tcp_queue_rcv',
            EVENT_TYPE_SOCK_UDP_IN: 'udp_queue_rcv_skb',
            EVENT_TYPE_SOCK_DROP: 'tcp_queue_rcv',
        }
        func_name = event.function_name.decode('utf-8', errors='ignore').strip()
        if not func_name:
            func_name = event_type_func_map.get(event.event_type, 'unknown')

        # Most layer-specific events are inbound (for now)
        direction = 'Inbound'

        # Only verdict events have verdicts, IN events don't
        is_verdict_event = event.event_type in [
            EVENT_TYPE_TC_VERDICT, EVENT_TYPE_NAT_PRE_VERDICT, EVENT_TYPE_CT_VERDICT,
            EVENT_TYPE_ROUTE_VERDICT, EVENT_TYPE_TCP_DROP, EVENT_TYPE_UDP_DROP, EVENT_TYPE_SOCK_DROP
        ]
        if not is_verdict_event:
            verdict_name = "UNKNOWN"

    # ===== STEP 2: Create UnifiedEvent =====
    unified_event = UnifiedEvent(
        timestamp=float(event.timestamp) / 1_000_000_000.0,  # Convert ns to seconds
        session_id=self.session_id,
        skb_addr=skb_addr,
        event_type=event.event_type,
        func_name=func_name,
        function=func_name,
        hook=event.hook,
        hook_name=hook_name,
        layer=layer,
        trace_type=trace_type,
        verdict=event.verdict,
        verdict_name=verdict_name,
        verdict_raw=event.verdict_raw if hasattr(event, 'verdict_raw') else None,
        protocol=event.protocol,
        src_ip=event.src_ip,
        dst_ip=event.dst_ip,
        src_port=event.src_port,
        dst_port=event.dst_port,
        direction=direction,
        error_code=event.error_code if hasattr(event, 'error_code') else 0,
        chain_addr=event.chain_addr if hasattr(event, 'chain_addr') else None,
        expr_addr=event.expr_addr if hasattr(event, 'expr_addr') else None,
        chain_depth=event.chain_depth if hasattr(event, 'chain_depth') else 0,
        rule_seq=event.rule_seq if hasattr(event, 'rule_seq') else None,
        rule_handle=event.rule_handle if hasattr(event, 'rule_handle') else None,
        queue_num=event.queue_num if hasattr(event, 'queue_num') else 0,
        has_queue_bypass=bool(event.has_queue_bypass) if hasattr(event, 'has_queue_bypass') else False,
        pid=event.pid,
        cpu_id=event.cpu_id,
        comm=event.comm.decode('utf-8', errors='ignore').strip() if hasattr(event, 'comm') else "",
        length=event.length,
    )

    # ===== STEP 3: Feed to session engine =====
    # THIS IS WHERE THE MAGIC HAPPENS!
    # Session engine will:
    # - Log event to file (for offline replay)
    # - Process through SessionStatsTracker (for real-time stats)
    # - Use SAME logic as realtime tracer
    if self.session_engine is not None:
        self.session_engine.process_unified_event(unified_event)

    # ===== STEP 4: Legacy stats tracking (for backward compatibility) =====
    # Keep minimal stats for old APIs
    with self.lock:
        self.total_events += 1
        self._update_stats()

        # Optional: Send to realtime extension if available
        if REALTIME_AVAILABLE and realtime:
            try:
                realtime.process_session_event({
                    'hook': event.hook,
                    'func_name': func_name,
                    'layer': layer,
                    'direction': direction,
                    'verdict': event.verdict,
                    'protocol': event.protocol,
                    'src_ip': self._format_ip(event.src_ip),
                    'dst_ip': self._format_ip(event.dst_ip),
                    'timestamp': time.time(),
                    'skb_addr': hex(event.skb_addr) if event.skb_addr else None,
                    'trace_type': trace_type
                }, self.session_id)
            except Exception as e:
                pass

    # ===== DONE! =====
    # All counting logic is now in SessionStatsTracker (via session_engine)
    # No more:
    # - self.packet_traces
    # - self.completed_traces
    # - Manual counting of verdicts, layers, hooks
    # - Separate logic for different event types
    #
    # Everything is unified through session_engine!


def _format_ip(self, ip_int: int) -> str:
    """Helper to format IP address"""
    return f"{(ip_int >> 24) & 0xFF}.{(ip_int >> 16) & 0xFF}.{(ip_int >> 8) & 0xFF}.{ip_int & 0xFF}"

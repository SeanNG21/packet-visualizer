#!/usr/bin/env python3
"""
Automated refactoring script for app.py
This script will refactor app.py to use pipeline_model.py
"""

import re

def refactor_app():
    """Refactor app.py to use unified pipeline_model"""

    print("[*] Reading app.py...")
    with open('app.py', 'r') as f:
        content = f.read()

    print("[*] Creating backup...")
    with open('app.py.backup', 'w') as f:
        f.write(content)

    # Step 1: Add import from pipeline_model after existing imports
    print("[*] Step 1: Adding import from pipeline_model...")

    # Find the last import line before os.makedirs
    import_section_end = 'from trace_models import TraceSession, PacketTrace, NFTEvent, UniversalEvent'

    new_import = """from trace_models import TraceSession, PacketTrace, NFTEvent, UniversalEvent

# ============================================
# UNIFIED PIPELINE MODEL - Single Source of Truth
# ============================================
from pipeline_model import (
    # Constants
    HOOK_MAP, VERDICT_MAP, ERROR_MAP, PROTO_MAP,
    # Event types
    EVENT_TYPE_FUNCTION_CALL, EVENT_TYPE_NFT_CHAIN, EVENT_TYPE_NFT_RULE,
    EVENT_TYPE_NF_VERDICT, EVENT_TYPE_GRO_IN, EVENT_TYPE_TC_IN,
    EVENT_TYPE_TC_VERDICT, EVENT_TYPE_NAT_PRE_IN, EVENT_TYPE_NAT_PRE_VERDICT,
    EVENT_TYPE_CT_IN, EVENT_TYPE_CT_VERDICT, EVENT_TYPE_ROUTE_IN,
    EVENT_TYPE_ROUTE_VERDICT, EVENT_TYPE_TCP_IN, EVENT_TYPE_TCP_DROP,
    EVENT_TYPE_UDP_IN, EVENT_TYPE_UDP_DROP, EVENT_TYPE_SOCK_TCP_IN,
    EVENT_TYPE_SOCK_UDP_IN, EVENT_TYPE_SOCK_DROP,
    # Mappings
    FUNCTION_TO_LAYER as UNIFIED_FUNCTION_TO_LAYER,
    EVENT_TYPE_TO_LAYER, PIPELINE_TOPOLOGY,
    # Functions
    refine_layer_by_hook, detect_packet_direction,
    get_layer_from_function, get_layer_from_event_type,
    # Classes
    NodeStats, PipelineStats, BasePipelineEngine,
    # Filters
    EXCLUDED_PORTS as UNIFIED_EXCLUDED_PORTS, should_filter_event
)"""

    content = content.replace(import_section_end, new_import)

    # Step 2: Remove duplicate constants
    print("[*] Step 2: Removing duplicate constants...")

    # Remove EVENT_TYPE constants
    content = re.sub(
        r'# Event type constants matching BPF.*?EVENT_TYPE_SOCK_DROP     = 25\n\n',
        '# Event type constants imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove EVENT_TYPE_TO_LAYER
    content = re.sub(
        r'# Event type to layer mapping.*?3: \'Netfilter\',         # NF_VERDICT\n\}\n\n',
        '# EVENT_TYPE_TO_LAYER imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove FUNCTION_TO_LAYER
    content = re.sub(
        r"FUNCTION_TO_LAYER = \{.*?'dev_hard_start_xmit': 'Driver TX',\n\}\n\n",
        '# FUNCTION_TO_LAYER imported from pipeline_model (as UNIFIED_FUNCTION_TO_LAYER)\nFUNCTION_TO_LAYER = UNIFIED_FUNCTION_TO_LAYER\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove PIPELINE_STRUCTURE (will use PIPELINE_TOPOLOGY instead)
    content = re.sub(
        r"PIPELINE_STRUCTURE = \{.*?\]\n\}\n\n",
        '# PIPELINE_STRUCTURE replaced by PIPELINE_TOPOLOGY from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Step 3: Remove duplicate functions
    print("[*] Step 3: Removing duplicate functions...")

    # Remove refine_layer_by_hook
    content = re.sub(
        r'def refine_layer_by_hook\(func_name: str, base_layer: str, hook: int\) -> str:.*?return base_layer\n\n',
        '# refine_layer_by_hook imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove detect_packet_direction
    content = re.sub(
        r'def detect_packet_direction\(func_name: str, layer: str\) -> str:.*?return "Unknown"\n\n',
        '# detect_packet_direction imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    print("[*] Writing refactored file...")
    with open('app.py', 'w') as f:
        f.write(content)

    print("[✓] Refactoring complete!")
    print("[✓] Backup saved to: app.py.backup")
    print("")
    print("Manual steps still needed:")
    print("1. Update TraceSession class to inherit from BasePipelineEngine")
    print("2. Update PacketTrace to include realtime_like_stats")
    print("3. Update event format to include 'node' and 'direction'")
    print("4. Test the refactored code")

if __name__ == '__main__':
    refactor_app()

#!/usr/bin/env python3
"""
Automated refactoring script for realtime_extension.py
This script will refactor realtime_extension.py to use pipeline_model.py
"""

import re

def refactor_realtime_extension():
    """Refactor realtime_extension.py to use unified pipeline_model"""

    print("[*] Reading realtime_extension.py...")
    with open('realtime_extension.py', 'r') as f:
        content = f.read()

    print("[*] Creating backup...")
    with open('realtime_extension.py.backup', 'w') as f:
        f.write(content)

    # Step 1: Add import from pipeline_model
    print("[*] Step 1: Adding import from pipeline_model...")
    old_imports = """# Metrics bucket manager for time-series
from metrics_bucket_manager import MetricsBucketManager

# ============================================
# MAPPINGS AND CONSTANTS
# ============================================"""

    new_imports = """# Metrics bucket manager for time-series
from metrics_bucket_manager import MetricsBucketManager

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
    FUNCTION_TO_LAYER, EVENT_TYPE_TO_LAYER, PIPELINE_TOPOLOGY,
    # Functions
    refine_layer_by_hook, detect_packet_direction,
    get_layer_from_function, get_layer_from_event_type,
    # Classes
    NodeStats, PipelineStats, BasePipelineEngine,
    # Filters
    EXCLUDED_PORTS, should_filter_event
)

# ============================================
# LEGACY CONSTANTS (for backward compatibility)
# ============================================"""

    content = content.replace(old_imports, new_imports)

    # Step 2: Remove duplicate constant definitions
    print("[*] Step 2: Removing duplicate constants...")

    # Remove HOOK_MAP
    content = re.sub(
        r'HOOK_MAP = \{[^}]+\}\n\n',
        '# HOOK_MAP imported from pipeline_model\n\n',
        content
    )

    # Remove VERDICT_MAP
    content = re.sub(
        r'# Verdict constants.*?\nVERDICT_MAP = \{[^}]+\}\n\n',
        '# VERDICT_MAP imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove ERROR_MAP
    content = re.sub(
        r'ERROR_MAP = \{[^}]+\}\n\n',
        '# ERROR_MAP imported from pipeline_model\n\n',
        content
    )

    # Remove PROTO_MAP
    content = re.sub(
        r'PROTO_MAP = \{[^}]+\}\n\n',
        '# PROTO_MAP imported from pipeline_model\n\n',
        content
    )

    # Remove EVENT_TYPE constants
    content = re.sub(
        r'# Event type constants.*?EVENT_TYPE_SOCK_DROP     = 25\n\n',
        '# Event type constants imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove FUNCTION_TO_LAYER
    content = re.sub(
        r"# Function → Pipeline Layer mapping.*?'dev_hard_start_xmit': 'Driver TX',\n\}\n\n",
        '# FUNCTION_TO_LAYER imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove EVENT_TYPE_TO_LAYER
    content = re.sub(
        r"# Event type to layer mapping.*?3: 'Netfilter',         # NF_VERDICT\n\}\n\n",
        '# EVENT_TYPE_TO_LAYER imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Step 3: Remove duplicate function definitions
    print("[*] Step 3: Removing duplicate functions...")

    # Remove refine_layer_by_hook function
    content = re.sub(
        r'def refine_layer_by_hook\(func_name: str, base_layer: str, hook: int\) -> str:.*?return base_layer\n\n',
        '# refine_layer_by_hook imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    # Remove detect_packet_direction_new function
    content = re.sub(
        r'def detect_packet_direction_new\(func_name: str, layer: str, hook: int = 255\) -> str:.*?return "Inbound"\n\n',
        '# detect_packet_direction imported from pipeline_model\n\n',
        content,
        flags=re.DOTALL
    )

    print("[*] Writing refactored file...")
    with open('realtime_extension.py', 'w') as f:
        f.write(content)

    print("[✓] Refactoring complete!")
    print("[✓] Backup saved to: realtime_extension.py.backup")
    print("")
    print("Manual steps still needed:")
    print("1. Update RealtimeStats class to inherit from BasePipelineEngine")
    print("2. Update SessionStatsTracker class to inherit from BasePipelineEngine")
    print("3. Test the refactored code")

if __name__ == '__main__':
    refactor_realtime_extension()

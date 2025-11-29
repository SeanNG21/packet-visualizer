# Nftables Nested Chains and chain_exit Events

## Overview

Nftables supports **nested chains** (also called "user-defined chains") which are chains called from base chains using `jump` or `goto` verdicts. This creates a chain call stack with different depths.

## Chain Depth

### Base Chain (depth=0)
Base chains are directly attached to netfilter hooks:
```nft
chain input {
    type filter hook input priority 0;  # ← Base chain (depth=0)
    # Rules here...
}
```

### User-Defined Chains (depth>0)
Chains called via `jump` or `goto`:
```nft
chain input {
    type filter hook input priority 0;
    ip saddr 10.0.0.2 jump my_chain  # ← Call nested chain
}

chain my_chain {  # ← User-defined chain (depth=1 when called)
    tcp dport 80 accept
    tcp dport 443 accept
}
```

## Multiple chain_exit Events

When a packet traverses nested chains, you'll see **multiple `chain_exit` events**:

### Example Flow:

```
1. Enter base chain (INPUT hook)           → depth=0
2. rule_eval: jump to user-defined chain   → depth=0
3. Enter user-defined chain                → depth=1
4. rule_eval: accept                       → depth=1
5. chain_exit from user-defined chain      → depth=1 ← First chain_exit
6. Return to base chain                    → depth=0
7. chain_exit from base chain              → depth=0 ← Second chain_exit
```

### User's Log Example:

```json
{
  "nft_events": [
    {
      "trace_type": "rule_eval",
      "verdict": "ACCEPT",
      "chain_depth": 1  // ← In nested chain
    },
    {
      "trace_type": "rule_eval",
      "verdict": "DROP",
      "chain_depth": 1  // ← Still in nested chain
    },
    {
      "trace_type": "chain_exit",
      "verdict": "STOLEN",
      "chain_depth": 1  // ← Exit nested chain (FILTERED OUT)
    },
    {
      "trace_type": "chain_exit",
      "verdict": "STOLEN",
      "chain_depth": 0  // ← Exit base chain (KEPT)
    }
  ]
}
```

## Why This Happens

### Nftables Chain Call Mechanism:

1. **Base chain** processes packet at hook (INPUT, OUTPUT, etc.)
2. Rule matches with **jump** verdict → Call user-defined chain
3. **Nested chain** executes rules
4. Nested chain returns verdict to base chain → **chain_exit depth=1**
5. Base chain continues or exits → **chain_exit depth=0**

### Verdict Transformation:

When nested chain returns to base chain:
- `DROP` verdict → Transformed to `STOLEN` (code 2)
- `ACCEPT` verdict → Passed through
- This is why you see `verdict: "STOLEN"` at both chain exits

## JSON Export Filtering

To make JSON output cleaner and less confusing, we **filter out nested chain_exit events** (depth > 0).

### Before Filtering:
```json
{
  "nft_events": [
    {"trace_type": "rule_eval", "chain_depth": 1},
    {"trace_type": "chain_exit", "chain_depth": 1},  // ← Confusing
    {"trace_type": "chain_exit", "chain_depth": 0}
  ],
  "nft_events_count": 3
}
```

### After Filtering:
```json
{
  "nft_events": [
    {"trace_type": "rule_eval", "chain_depth": 1},
    {"trace_type": "chain_exit", "chain_depth": 0}  // ← Clean!
  ],
  "nft_events_count": 2
}
```

### What Gets Filtered:

✅ **KEPT in JSON export:**
- All `rule_eval` events (any depth)
- All `hook_exit` events
- `chain_exit` events with **depth=0** (base chain exit)

❌ **FILTERED from JSON export:**
- `chain_exit` events with **depth>0** (nested chain exits)

**Reason**: Nested chain exits are implementation details. Users care about:
1. Which rules were evaluated (rule_eval)
2. Final verdict at base chain exit (chain_exit depth=0)

## Code Implementation

### Location: `backend/app.py:614-619`

```python
elif trace_type in ['chain_exit', 'rule_eval', 'hook_exit']:
    # FIX: Filter out nested chain_exit (depth > 0)
    if trace_type == 'chain_exit' and event.get('chain_depth', 0) > 0:
        continue  # Skip nested chain exits
    nft_events.append(event)
```

## How to Identify Nested Chains in Ruleset

### Check your nftables config:

```bash
sudo nft list ruleset
```

Look for:

1. **Jump verdicts** (creates nested chain, preserves call stack):
   ```nft
   ip saddr 10.0.0.2 jump whitelist_check  # ← Calls nested chain
   ```

2. **Goto verdicts** (jumps to chain, doesn't preserve call stack):
   ```nft
   ip saddr 10.0.0.2 goto whitelist_check
   ```

3. **User-defined chains** (chains without `type ... hook`):
   ```nft
   chain whitelist_check {  # ← No "type filter hook" = user-defined
       tcp dport 80 accept
       drop
   }
   ```

## Debugging Nested Chains

### Enable nftables trace:
```nft
# Add nftrace to rules
nft add rule inet dbfilter input tcp dport 5432 meta nftrace set 1
```

### Monitor trace:
```bash
sudo nft monitor trace
```

Output will show:
```
trace id ... inet dbfilter input packet: ...
trace id ... inet dbfilter input rule ... jump some_chain  (depth 0)
trace id ... inet dbfilter some_chain rule ... accept       (depth 1)
trace id ... inet dbfilter some_chain verdict accept        (depth 1)  ← Nested exit
trace id ... inet dbfilter input verdict accept             (depth 0)  ← Base exit
```

## Impact on Statistics

### Trace Completion:

Only **main chain exit** (depth=0) triggers trace completion:

```python
# app.py:1257
if event.verdict in [0, 2] and event.chain_depth == 0:
    complete_trace()  # ← Only complete on base chain exit
```

**Without depth check**:
- Trace would complete at nested chain exit → Duplicate traces ❌

**With depth check**:
- Trace completes only at base chain exit → Single trace per packet ✓

## Common Scenarios

### Scenario 1: Simple Base Chain (No Nesting)

**Ruleset:**
```nft
chain input {
    type filter hook input priority 0;
    tcp dport 5432 drop  # ← No jump/goto
}
```

**Events:**
```
rule_eval depth=0
chain_exit depth=0  ← Only ONE chain_exit
```

### Scenario 2: Nested Chain via Jump

**Ruleset:**
```nft
chain input {
    type filter hook input priority 0;
    tcp dport 5432 jump db_check  # ← Jump creates nesting
}

chain db_check {
    ip saddr 10.0.0.2 accept
    drop
}
```

**Events:**
```
rule_eval depth=0  (jump to db_check)
rule_eval depth=1  (in db_check: drop)
chain_exit depth=1  ← Nested chain exit (FILTERED)
chain_exit depth=0  ← Base chain exit (KEPT)
```

### Scenario 3: Multiple Nested Levels

**Ruleset:**
```nft
chain input {
    tcp dport 5432 jump level1
}

chain level1 {
    ip saddr 10.0.0.0/24 jump level2
}

chain level2 {
    tcp flags syn accept
}
```

**Events:**
```
rule_eval depth=0  (jump to level1)
rule_eval depth=1  (jump to level2)
rule_eval depth=2  (accept)
chain_exit depth=2  ← Filtered
chain_exit depth=1  ← Filtered
chain_exit depth=0  ← KEPT
```

## FAQ

### Q: Why not keep all chain_exit events?

**A:** It creates confusion and duplicate information. The final verdict is what matters, and that's always at depth=0.

### Q: How do I know which user-defined chains were called?

**A:** Check the `rule_eval` events - they include `chain_addr` and `chain_depth` which shows the chain call stack.

### Q: Does filtering affect accuracy?

**A:** No. All rule evaluations are still logged. We only remove redundant nested chain exit events from JSON export.

### Q: Can I see nested chain exits if needed?

**A:** Yes, they're still in the internal trace. Only filtered from JSON export. You can modify the filter in `app.py:617` if you need them.

## Related Files

- `backend/app.py:614-619` - Nested chain_exit filtering
- `backend/app.py:1257` - Trace completion logic (depth=0 only)
- `docs/PACKET_GROUPING_LOGIC.md` - Overall packet grouping documentation

## References

- [Nftables Wiki - Jumping to chain](https://wiki.nftables.org/wiki-nftables/index.php/Jumping_to_chain)
- [Nftables Man Page - Verdict statements](https://www.netfilter.org/projects/nftables/manpage.html)

# Bug Fixes: Hook Exit Events & Missing Layers

## Vấn đề ban đầu (từ user log)

### Log hiện tượng:
```json
{
  "nft_events": [
    {"trace_type": "hook_exit", "verdict": "ACCEPT", "hook": 0, "pf": 0},  // ❌ 1
    {"trace_type": "hook_exit", "verdict": "ACCEPT", "hook": 0, "pf": 0},  // ❌ 2
    {"trace_type": "hook_exit", "verdict": "ACCEPT", "hook": 0, "pf": 0},  // ❌ 3
    {"trace_type": "rule_eval", "verdict": "CONTINUE", "hook": 1, "pf": 2},
    {"trace_type": "rule_eval", "verdict": "DROP", "hook": 1, "pf": 2},
    {"trace_type": "chain_exit", "verdict": "STOLEN", "hook": 1, "pf": 2}
  ],
  "functions_path": ["ip_local_deliver"]  // ❌ Chỉ có 1 function
}
```

### Các vấn đề:

1. **3 lần `hook_exit` với `hook=0, pf=0`**
   - hook=0 là default value (không phải PRE_ROUTING thật!)
   - pf=0 là default value (IPv4 phải là pf=2!)
   - Không biết đây là hook nào (PREROUTING? INPUT? OUTPUT?)
   - chain_addr=null → không phải từ nft_do_chain

2. **Chỉ thấy 1 function: `ip_local_deliver`**
   - Không thấy: ip_rcv, ip_route_input, tcp_v4_rcv, tcp_queue_rcv
   - Packet (loopback 127.0.0.1→127.0.0.1:8888) phải đi qua nhiều layers hơn

3. **Không biết chain nào** (PREROUTING? INPUT?)

## Root Cause Analysis

### Bug 1: `kretprobe__nf_hook_slow` không đọc hook và pf từ hook_map

**File**: `backend/ebpf/full_tracer.bpf.c:1415-1475`

**Code cũ**:
```c
int kretprobe__nf_hook_slow(struct pt_regs *ctx)
{
    ...
    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.event_type = EVENT_TYPE_NF_VERDICT;
    evt.skb_addr = skb_addr;
    evt.verdict = verdict;

    // ❌ BUG: Không đọc hook và pf từ hook_map!
    // evt.hook = 0 (default)
    // evt.pf = 0 (default)

    enrich_from_packet_cache(&evt);  // Chỉ có protocol, IP, port
    events.perf_submit(ctx, &evt, sizeof(evt));
    ...
}
```

**Kprobe đã lưu hook/pf** (line 1386-1413):
```c
int kprobe__nf_hook_slow(struct pt_regs *ctx)
{
    ...
    u8 hook = 0, pf = 0;
    bpf_probe_read_kernel(&hook, sizeof(hook), state);
    bpf_probe_read_kernel(&pf, sizeof(pf), (char *)state + 1);

    struct hook_state hs = {.hook = hook, .pf = pf};
    hook_map.update(&skb_addr, &hs);  // ✓ Đã lưu vào map
}
```

**Hậu quả**:
- evt.hook = 0 (default) → log hiển thị hook=0
- evt.pf = 0 (default) → log hiển thị pf=0
- Không biết packet đi qua hook nào (PREROUTING? INPUT? OUTPUT?)

### Bug 2: 3 lần hook_exit ACCEPT

**Nguyên nhân**:
- `nf_hook_slow` được gọi 3 lần cho cùng 1 packet
- Mỗi lần là 1 netfilter hook khác nhau
- Nhưng vì bug 1 (hook=0 default) → không biết là hook nào
- Có thể là: PREROUTING (0) → INPUT (1) → (LOCAL_OUT hoặc FORWARD?)

**Đây KHÔNG PHẢI là bug**:
- Packet loopback thật sự đi qua nhiều hooks
- Mỗi hook_exit event là hợp lệ
- Vấn đề là không có hook value đúng để phân biệt

### Bug 3: Missing functions/layers

**Nguyên nhân**:
- Loopback traffic (127.0.0.1) có path ngắn hơn external traffic
- Bỏ qua: GRO, TC Ingress/Egress (không cần offload/shaping cho loopback)
- **NHƯNG** vẫn phải qua: ip_rcv, ip_route_input, tcp_v4_rcv

**Lý do không thấy**:
1. ❌ `ip_rcv`, `ip_rcv_finish` không có trong `FUNCTION_TO_LAYER`
   - → Khi trace, layer = "Unknown" → có thể bị filter
2. ❌ `IP Receive` không có trong `PIPELINE_TOPOLOGY`
   - → Frontend không hiển thị node này
3. ⚠️ Có thể loopback kernel path tối ưu bỏ qua một số functions

## Fixes Applied

### Fix 1: Đọc hook và pf từ hook_map

**File**: `backend/ebpf/full_tracer.bpf.c`

**Thay đổi**:
```c
int kretprobe__nf_hook_slow(struct pt_regs *ctx)
{
    ...
    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.event_type = EVENT_TYPE_NF_VERDICT;
    evt.skb_addr = skb_addr;
    evt.verdict = verdict;

    // ✅ FIX: Read hook and pf from hook_map (saved by kprobe__nf_hook_slow)
    struct hook_state *hs = hook_map.lookup(&skb_addr);
    if (hs) {
        evt.hook = hs->hook;
        evt.pf = hs->pf;
    }

    enrich_from_packet_cache(&evt);
    events.perf_submit(ctx, &evt, sizeof(evt));
    ...
}
```

**Kết quả**:
- ✅ evt.hook = hook thật (0, 1, 2, 3, 4)
- ✅ evt.pf = pf thật (2 cho IPv4, 10 cho IPv6)
- ✅ Log sẽ hiển thị hook chính xác
- ✅ Có thể phân biệt PREROUTING vs INPUT vs OUTPUT

### Fix 2: Thêm IP Receive vào pipeline

**File**: `backend/pipeline_model.py`

**Thay đổi 1: FUNCTION_TO_LAYER**:
```python
FUNCTION_TO_LAYER = {
    ...
    # IP Receive (before local delivery decision)
    'ip_rcv': 'IP Receive',
    'ip_rcv_core': 'IP Receive',
    'ip_rcv_finish': 'IP Receive',
    ...
}
```

**Thay đổi 2: PIPELINE_TOPOLOGY**:
```python
PIPELINE_TOPOLOGY = {
    'Inbound': {
        'nodes': [
            'GRO',
            'TC Ingress',
            'IP Receive',           # ✅ NEW
            'Netfilter PREROUTING',
            'Conntrack',
            'NAT PREROUTING',
            'Routing Decision',
            'Local Delivery',
            'Netfilter INPUT',
            'TCP/UDP',
            'Socket',
        ],
        'edges': [
            ('GRO', 'TC Ingress'),
            ('TC Ingress', 'IP Receive'),           # ✅ NEW
            ('IP Receive', 'Netfilter PREROUTING'), # ✅ NEW
            ...
        ]
    }
}
```

**File**: `backend/realtime_extension.py`

**Thay đổi: SessionStatsTracker pipelines**:
```python
self.pipelines: Dict[str, PipelineStats] = {
    'Inbound': PipelineStats(active_nodes={
        'GRO', 'TC Ingress', 'IP Receive',  # ✅ Added 'IP Receive'
        'Netfilter PREROUTING', 'Conntrack', 'NAT PREROUTING', 'Routing Decision'
    }),
    ...
}
```

**Kết quả**:
- ✅ ip_rcv, ip_rcv_finish có layer = "IP Receive"
- ✅ Frontend sẽ hiển thị node "IP Receive" trong pipeline graph
- ✅ Stats sẽ count packets qua IP Receive layer

## Expected Results After Fixes

### Log mới sẽ như thế nào:

```json
{
  "nft_events": [
    {"trace_type": "hook_exit", "verdict": "ACCEPT", "hook": 0, "pf": 2},  // ✅ PREROUTING
    {"trace_type": "hook_exit", "verdict": "ACCEPT", "hook": 1, "pf": 2},  // ✅ INPUT
    {"trace_type": "hook_exit", "verdict": "ACCEPT", "hook": 3, "pf": 2},  // ✅ OUTPUT (nếu có)
    {"trace_type": "rule_eval", "verdict": "CONTINUE", "hook": 1, "pf": 2},
    {"trace_type": "rule_eval", "verdict": "DROP", "hook": 1, "pf": 2},
    {"trace_type": "chain_exit", "verdict": "STOLEN", "hook": 1, "pf": 2}
  ],
  "functions_path": [
    "ip_rcv",              // ✅ NEW
    "ip_rcv_finish",       // ✅ NEW (có thể)
    "ip_route_input_noref",// ✅ (có thể thấy)
    "ip_local_deliver",    // ✅ (đã có)
    "tcp_v4_rcv",          // ✅ (có thể thấy)
    "tcp_queue_rcv"        // ✅ (có thể thấy)
  ]
}
```

### Hook mapping:
- hook=0, pf=2 → Netfilter PREROUTING (IPv4)
- hook=1, pf=2 → Netfilter INPUT (IPv4)
- hook=2, pf=2 → Netfilter FORWARD (IPv4)
- hook=3, pf=2 → Netfilter OUTPUT (IPv4)
- hook=4, pf=2 → Netfilter POSTROUTING (IPv4)

### Pipeline flow (loopback inbound):
```
GRO (có thể bỏ qua)
  ↓
TC Ingress (có thể bỏ qua)
  ↓
IP Receive (ip_rcv) ← ✅ SẼ THẤY
  ↓
Netfilter PREROUTING (hook=0) ← ✅ hook_exit ACCEPT
  ↓
Conntrack (nf_conntrack_in) ← có thể thấy
  ↓
NAT PREROUTING
  ↓
Routing Decision (ip_route_input_noref) ← có thể thấy
  ↓
Local Delivery (ip_local_deliver) ← ✅ ĐÃ THẤY
  ↓
Netfilter INPUT (hook=1) ← ✅ hook_exit ACCEPT, rule_eval, chain_exit
  ↓
TCP/UDP (tcp_v4_rcv) ← có thể thấy
  ↓
Socket (tcp_queue_rcv) ← có thể thấy
```

## Notes về Loopback Traffic

Loopback (127.0.0.1) có optimized path trong kernel:
1. Bỏ qua driver RX/TX, GRO, hardware offloads
2. Bỏ qua TC ingress/egress (không cần shaping)
3. **NHƯNG** vẫn đi qua:
   - IP layer (ip_rcv, ip_local_deliver)
   - Netfilter hooks (PREROUTING, INPUT, OUTPUT, POSTROUTING)
   - Transport layer (tcp_v4_rcv, udp_rcv)
   - Socket layer (tcp_queue_rcv)

4. Có thể thấy ít functions hơn external traffic vì:
   - Kernel tối ưu một số paths
   - Inline functions không trace được
   - Một số functions chỉ gọi cho external traffic

## Testing

### Test case: Loopback traffic

```bash
# Terminal 1: Start tracer
curl -X POST http://localhost:5000/api/sessions -d '{"mode":"full"}'

# Terminal 2: Generate loopback traffic
nc -l 8888 &
echo "test" | nc 127.0.0.1 8888

# Terminal 1: Get results
curl http://localhost:5000/api/sessions/{session_id} | jq '.nft_events'
```

### Expected:
- ✅ hook_exit events với hook value đúng (0, 1, 3, 4)
- ✅ pf=2 cho IPv4
- ✅ Thấy ip_rcv trong functions_path
- ✅ Frontend hiển thị "IP Receive" node

## Files Changed

- `backend/ebpf/full_tracer.bpf.c` - Fix kretprobe__nf_hook_slow
- `backend/pipeline_model.py` - Thêm IP Receive functions và pipeline
- `backend/realtime_extension.py` - Update SessionStatsTracker pipelines (3 chỗ)

## Related Issues

- Hook exit duplicate: GIẢI THÍCH - đây là behavior đúng (packet đi qua nhiều hooks)
- Missing functions: ĐÃ FIX - thêm IP Receive layer
- Wrong hook/pf values: ĐÃ FIX - đọc từ hook_map

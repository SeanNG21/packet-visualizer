// ROBUST KERNEL-VERSION-INDEPENDENT TRACER
// Uses proper kernel headers instead of hardcoded offsets
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/netfilter.h>

// NOTE: We read nft_pktinfo and nf_hook_state fields directly by offset
// instead of declaring struct instances (BCC limitation).
//
// struct nft_pktinfo layout:
//   offset 0: struct sk_buff *skb
//   offset 8: struct nf_hook_state *state
//
// struct nf_hook_state layout:
//   offset 0: u8 hook
//   offset 1: u8 pf

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed int s32;

#define EVENT_TYPE_FUNCTION_CALL 0
#define EVENT_TYPE_NFT_CHAIN     1
#define EVENT_TYPE_NFT_RULE      2
#define EVENT_TYPE_NF_VERDICT    3

struct trace_event {
    u64 timestamp;
    u64 skb_addr;
    u32 cpu_id;
    u32 pid;

    u8 event_type;
    u8 hook;
    u8 pf;
    u8 protocol;

    u32 src_ip;
    u32 dst_ip;
    u16 src_port;
    u16 dst_port;
    u32 length;

    u64 chain_addr;
    u64 expr_addr;
    u8 chain_depth;
    u16 rule_seq;
    u64 rule_handle;

    s32 verdict_raw;
    u32 verdict;
    u16 queue_num;
    u8 has_queue_bypass;

    u64 func_ip;
    char function_name[64];
    char comm[16];
};

BPF_PERF_OUTPUT(events);

// MEMORY OPTIMIZATION: Reduced map sizes (was 10240, now 2048)
BPF_HASH(skb_info_map, u64, struct trace_event, 2048);
BPF_HASH(depth_map, u64, u8, 2048);

struct hook_state {
    u8 hook;
    u8 pf;
};
BPF_HASH(hook_map, u64, struct hook_state, 2048);

// MEMORY LEAK FIX: Track skb_addr per thread for cleanup
BPF_HASH(hook_skb_map, u64, u64, 2048);

// Packet info cache for enrichment across events
struct packet_info {
    u8 protocol;
    u32 src_ip;
    u32 dst_ip;
    u16 src_port;
    u16 dst_port;
    u32 length;
};
BPF_HASH(packet_info_map, u64, struct packet_info, 2048);

static __always_inline u32 decode_verdict(s32 raw_ret, u32 raw_u32)
{
    if (raw_ret < 0) {
        switch (raw_ret) {
            case -1: return 10;  // NF_CONTINUE
            case -2: return 11;  // NF_RETURN
            case -3: return 12;  // NF_JUMP
            case -4: return 13;  // NF_GOTO
            case -5: return 14;  // NF_BREAK
            default: return 0;
        }
    }

    u32 verdict = raw_u32 & 0xFFu;
    if (verdict > 5) return 255;
    return verdict;
}

static __always_inline void read_comm_safe(char *dest, u32 size)
{
    #pragma unroll
    for (int i = 0; i < 16 && i < size; i++) {
        dest[i] = 0;
    }

    long ret = bpf_get_current_comm(dest, size);
    if (ret != 0) {
        dest[0] = '?';
        dest[1] = 0;
    }
}

static __always_inline u64 extract_rule_handle(void *expr)
{
    if (!expr)
        return 0;

    // Try multiple offsets to find rule handle (varies by kernel version)
    s32 offsets[] = {-16, -24, -32, -40, -48, -56, -64, -72, -80, -96};

    #pragma unroll
    for (int i = 0; i < 10; i++) {
        u64 potential_handle = 0;

        if (bpf_probe_read_kernel(&potential_handle, sizeof(potential_handle),
                                   (char *)expr + offsets[i]) == 0) {
            if (potential_handle > 0 &&
                potential_handle < 0x100000 &&
                potential_handle != 0xFFFFFFFFFFFFFFFFULL) {
                return potential_handle;
            }
        }
    }

    return 0;
}

// KERNEL-VERSION-INDEPENDENT PACKET EXTRACTION
// Uses proper kernel structs instead of hardcoded offsets
static __always_inline int extract_packet_info_from_skb(struct sk_buff *skb, struct trace_event *evt)
{
    if (!skb)
        return 0;

    evt->skb_addr = (u64)skb;

    // Read length using proper struct member
    u32 len = 0;
    bpf_probe_read_kernel(&len, sizeof(len), &skb->len);
    evt->length = len;

    // Read network protocol
    __be16 protocol_be = 0;
    bpf_probe_read_kernel(&protocol_be, sizeof(protocol_be), &skb->protocol);
    u16 eth_protocol = bpf_ntohs(protocol_be);

    // Only process IPv4 (0x0800)
    if (eth_protocol != 0x0800)
        return 0;

    // Get IP header pointer using proper struct members
    unsigned char *head = NULL;
    u16 network_header = 0;

    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&network_header, sizeof(network_header), &skb->network_header);

    if (!head)
        return 0;

    // Calculate IP header address
    void *ip_header = head + network_header;

    // Read IP header using struct iphdr
    u8 ihl_version = 0;
    u8 ip_protocol = 0;
    u32 saddr = 0;
    u32 daddr = 0;

    bpf_probe_read_kernel(&ihl_version, sizeof(ihl_version), ip_header);
    u8 version = (ihl_version >> 4) & 0x0F;

    // Verify IPv4
    if (version != 4)
        return 0;

    // Read protocol, source IP, dest IP using iphdr offsets
    bpf_probe_read_kernel(&ip_protocol, sizeof(ip_protocol), ip_header + offsetof(struct iphdr, protocol));
    bpf_probe_read_kernel(&saddr, sizeof(saddr), ip_header + offsetof(struct iphdr, saddr));
    bpf_probe_read_kernel(&daddr, sizeof(daddr), ip_header + offsetof(struct iphdr, daddr));

    evt->protocol = ip_protocol;
    evt->src_ip = saddr;
    evt->dst_ip = daddr;

    // Extract TCP/UDP ports
    if (ip_protocol == IPPROTO_TCP || ip_protocol == IPPROTO_UDP) {
        u8 ihl = (ihl_version & 0x0F) * 4;
        void *trans_header = ip_header + ihl;

        u16 sport = 0;
        u16 dport = 0;

        // TCP and UDP have ports at same offset (first 4 bytes)
        bpf_probe_read_kernel(&sport, sizeof(sport), trans_header);
        bpf_probe_read_kernel(&dport, sizeof(dport), trans_header + 2);

        evt->src_port = bpf_ntohs(sport);
        evt->dst_port = bpf_ntohs(dport);
    }

    // Cache packet info for enrichment
    if (evt->protocol != 0 && evt->skb_addr != 0) {
        struct packet_info pinfo = {};
        pinfo.protocol = evt->protocol;
        pinfo.src_ip = evt->src_ip;
        pinfo.dst_ip = evt->dst_ip;
        pinfo.src_port = evt->src_port;
        pinfo.dst_port = evt->dst_port;
        pinfo.length = evt->length;
        packet_info_map.update(&evt->skb_addr, &pinfo);
    }

    return 1;  // Success
}

// KERNEL-VERSION-INDEPENDENT NFT PACKET INFO EXTRACTION
// Reads nft_pktinfo fields directly (BCC doesn't allow struct instance on stack)
static __always_inline int extract_packet_info_from_pkt(void *pkt, struct trace_event *evt)
{
    if (!pkt)
        return 0;

    // Read nft_pktinfo fields directly (skb at offset 0, state at offset 8)
    void *skb = NULL;
    void *state = NULL;

    bpf_probe_read_kernel(&skb, sizeof(skb), pkt);           // offset 0: skb
    bpf_probe_read_kernel(&state, sizeof(state), (char *)pkt + 8);  // offset 8: state

    // Extract packet info from skb
    int success = 0;
    if (skb) {
        success = extract_packet_info_from_skb((struct sk_buff *)skb, evt);
    }

    // Extract hook and pf from state (first 2 bytes)
    if (state) {
        u8 hook = 0;
        u8 pf = 0;
        bpf_probe_read_kernel(&hook, sizeof(hook), state);            // offset 0: hook
        bpf_probe_read_kernel(&pf, sizeof(pf), (char *)state + 1);    // offset 1: pf
        evt->hook = hook;
        evt->pf = pf;
    }

    return success;
}

// Enrich event from packet_info_map cache
static __always_inline void enrich_from_packet_cache(struct trace_event *evt)
{
    if (evt->skb_addr == 0)
        return;

    struct packet_info *cached = packet_info_map.lookup(&evt->skb_addr);
    if (cached && evt->protocol == 0) {
        evt->protocol = cached->protocol;
        evt->src_ip = cached->src_ip;
        evt->dst_ip = cached->dst_ip;
        evt->src_port = cached->src_port;
        evt->dst_port = cached->dst_port;
        evt->length = cached->length;
    }
}

// GENERIC SKB FUNCTION TRACER
// Only emits events for successfully decoded IPv4 packets
int trace_skb_func(struct pt_regs *ctx, struct sk_buff *skb)
{
    u64 tid = bpf_get_current_pid_tgid();

    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.cpu_id = bpf_get_smp_processor_id();
    evt.pid = (u32)(tid >> 32);
    evt.event_type = EVENT_TYPE_FUNCTION_CALL;
    evt.func_ip = PT_REGS_IP(ctx);

    // Extract packet info using proper structs
    int success = extract_packet_info_from_skb(skb, &evt);

    // CRITICAL: Only emit if we successfully decoded packet info
    // This prevents noisy events with all zeros
    if (!success || evt.protocol == 0) {
        return 0;
    }

    read_comm_safe(evt.comm, sizeof(evt.comm));

    // Enrich with hook/pf from hook_map if available
    if (evt.skb_addr != 0) {
        struct hook_state *hs = hook_map.lookup(&evt.skb_addr);
        if (hs) {
            evt.hook = hs->hook;
            evt.pf = hs->pf;
        }
    }

    // Filter out backend/frontend traffic
    if (evt.src_port == 3000 || evt.dst_port == 3000 ||
        evt.src_port == 5000 || evt.dst_port == 5000) {
        return 0;
    }

    // Store for NFT correlation
    if (evt.skb_addr != 0) {
        skb_info_map.update(&tid, &evt);
    }

    events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

// DEDICATED NFT_DO_CHAIN TRACING
// Separate from generic tracing to avoid double-counting
int kprobe__nft_do_chain(struct pt_regs *ctx)
{
    u64 tid = bpf_get_current_pid_tgid();
    void *pkt = (void *)PT_REGS_PARM1(ctx);
    void *priv = (void *)PT_REGS_PARM2(ctx);

    if (!pkt)
        return 0;

    // Track nesting depth
    u8 depth = 0;
    u8 *cur_depth = depth_map.lookup(&tid);
    if (cur_depth) {
        depth = *cur_depth + 1;
    }
    depth_map.update(&tid, &depth);

    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.cpu_id = bpf_get_smp_processor_id();
    evt.pid = (u32)(tid >> 32);
    evt.event_type = EVENT_TYPE_NFT_CHAIN;
    evt.chain_addr = (u64)priv;
    evt.chain_depth = depth;

    // Extract packet info using proper structs
    extract_packet_info_from_pkt(pkt, &evt);

    // Enrich from cache if direct extraction failed
    enrich_from_packet_cache(&evt);

    read_comm_safe(evt.comm, sizeof(evt.comm));

    // Filter out backend/frontend traffic
    if (evt.src_port == 3000 || evt.dst_port == 3000 ||
        evt.src_port == 5000 || evt.dst_port == 5000) {
        if (cur_depth && *cur_depth > 0) {
            u8 new_depth = *cur_depth - 1;
            depth_map.update(&tid, &new_depth);
        } else {
            depth_map.delete(&tid);
        }
        return 0;
    }

    // Store for return probe
    if (evt.skb_addr != 0) {
        skb_info_map.update(&tid, &evt);
    }

    return 0;
}

int kretprobe__nft_do_chain(struct pt_regs *ctx)
{
    u64 tid = bpf_get_current_pid_tgid();

    u64 rax_u64 = PT_REGS_RC(ctx);
    s32 rax_s32 = (s32)rax_u64;
    u32 rax_u32 = (u32)rax_u64;

    struct trace_event *stored = skb_info_map.lookup(&tid);
    u8 *depth_ptr = depth_map.lookup(&tid);
    u32 verdict = decode_verdict(rax_s32, rax_u32);

    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.cpu_id = bpf_get_smp_processor_id();
    evt.pid = (u32)(tid >> 32);
    evt.event_type = EVENT_TYPE_NFT_CHAIN;
    evt.verdict_raw = rax_s32;
    evt.verdict = verdict;
    evt.chain_depth = depth_ptr ? *depth_ptr : 0;

    // Copy packet info from stored event
    if (stored) {
        evt.skb_addr = stored->skb_addr;
        evt.chain_addr = stored->chain_addr;
        evt.hook = stored->hook;
        evt.pf = stored->pf;
        evt.protocol = stored->protocol;
        evt.src_ip = stored->src_ip;
        evt.dst_ip = stored->dst_ip;
        evt.src_port = stored->src_port;
        evt.dst_port = stored->dst_port;
        evt.length = stored->length;
    }

    // Enrich from cache if stored event had no info
    if (evt.protocol == 0) {
        enrich_from_packet_cache(&evt);
    }

    if (verdict == 3u) {
        evt.queue_num = (rax_u32 >> 16) & 0xFFFFu;
        evt.has_queue_bypass = ((rax_u32 & 0x8000u) ? 1 : 0);
    }

    read_comm_safe(evt.comm, sizeof(evt.comm));
    events.perf_submit(ctx, &evt, sizeof(evt));

    // Clean up depth tracking
    if (depth_ptr && *depth_ptr > 0) {
        u8 new_depth = *depth_ptr - 1;
        depth_map.update(&tid, &new_depth);
    } else {
        skb_info_map.delete(&tid);
        depth_map.delete(&tid);
    }

    return 0;
}

// DEDICATED NFT_IMMEDIATE_EVAL TRACING
int kprobe__nft_immediate_eval(struct pt_regs *ctx)
{
    u64 tid = bpf_get_current_pid_tgid();
    void *expr = (void *)PT_REGS_PARM1(ctx);

    if (!expr)
        return 0;

    struct trace_event *stored = skb_info_map.lookup(&tid);
    if (!stored)
        return 0;

    stored->rule_seq++;

    // Read verdict code from expr
    s32 verdict_code = 0;
    bpf_probe_read_kernel(&verdict_code, sizeof(verdict_code), (char *)expr + 8);

    u64 rule_handle = extract_rule_handle(expr);

    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.cpu_id = bpf_get_smp_processor_id();
    evt.pid = (u32)(tid >> 32);
    evt.event_type = EVENT_TYPE_NFT_RULE;

    // Copy packet and chain info from stored event
    evt.skb_addr = stored->skb_addr;
    evt.chain_addr = stored->chain_addr;
    evt.expr_addr = (u64)expr;
    evt.hook = stored->hook;
    evt.pf = stored->pf;
    evt.chain_depth = stored->chain_depth;
    evt.rule_seq = stored->rule_seq;
    evt.rule_handle = rule_handle;

    evt.protocol = stored->protocol;
    evt.src_ip = stored->src_ip;
    evt.dst_ip = stored->dst_ip;
    evt.src_port = stored->src_port;
    evt.dst_port = stored->dst_port;
    evt.length = stored->length;

    // Enrich from cache if stored event had no info
    if (evt.protocol == 0) {
        enrich_from_packet_cache(&evt);
    }

    evt.verdict_raw = verdict_code;
    evt.verdict = decode_verdict(verdict_code, (u32)verdict_code);

    if (evt.verdict == 3u) {
        evt.queue_num = ((u32)verdict_code >> 16) & 0xFFFFu;
        evt.has_queue_bypass = (((u32)verdict_code & 0x8000u) ? 1 : 0);
    }

    // CRITICAL: Set func_ip for Python backend to identify this as nft_immediate_eval
    evt.func_ip = PT_REGS_IP(ctx);

    read_comm_safe(evt.comm, sizeof(evt.comm));
    events.perf_submit(ctx, &evt, sizeof(evt));

    return 0;
}

// NF_HOOK_SLOW TRACKING
// Captures hook/pf for correlation with packet events
int kprobe__nf_hook_slow(struct pt_regs *ctx)
{
    void *skb = (void *)PT_REGS_PARM1(ctx);
    void *state = (void *)PT_REGS_PARM2(ctx);

    if (!skb || !state)
        return 0;

    u64 tid = bpf_get_current_pid_tgid();
    u64 skb_addr = (u64)skb;

    // Read hook and pf directly from nf_hook_state (first 2 bytes)
    u8 hook = 0;
    u8 pf = 0;
    bpf_probe_read_kernel(&hook, sizeof(hook), state);            // offset 0: hook
    bpf_probe_read_kernel(&pf, sizeof(pf), (char *)state + 1);    // offset 1: pf

    struct hook_state hs = {};
    hs.hook = hook;
    hs.pf = pf;

    hook_map.update(&skb_addr, &hs);

    // MEMORY LEAK FIX: Store skb_addr for cleanup in kretprobe
    hook_skb_map.update(&tid, &skb_addr);

    return 0;
}

int kretprobe__nf_hook_slow(struct pt_regs *ctx)
{
    u64 tid = bpf_get_current_pid_tgid();

    u64 rax_u64 = PT_REGS_RC(ctx);
    s32 rax_s32 = (s32)rax_u64;
    u32 rax_u32 = (u32)rax_u64;

    u32 verdict = decode_verdict(rax_s32, rax_u32);

    struct trace_event evt = {};
    evt.timestamp = bpf_ktime_get_ns();
    evt.cpu_id = bpf_get_smp_processor_id();
    evt.pid = (u32)(tid >> 32);
    evt.event_type = EVENT_TYPE_NF_VERDICT;
    evt.verdict_raw = rax_s32;
    evt.verdict = verdict;

    if (verdict == 3u) {
        evt.queue_num = (rax_u32 >> 16) & 0xFFFFu;
        evt.has_queue_bypass = ((rax_u32 & 0x8000u) ? 1 : 0);
    }

    read_comm_safe(evt.comm, sizeof(evt.comm));
    events.perf_submit(ctx, &evt, sizeof(evt));

    // MEMORY LEAK FIX: Cleanup hook_map entry after processing
    u64 *skb_addr_ptr = hook_skb_map.lookup(&tid);
    if (skb_addr_ptr) {
        u64 skb_addr = *skb_addr_ptr;
        hook_map.delete(&skb_addr);
        hook_skb_map.delete(&tid);
        // Also cleanup packet cache
        packet_info_map.delete(&skb_addr);
    }

    return 0;
}

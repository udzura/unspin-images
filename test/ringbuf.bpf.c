#include <asm/unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "ringbuf_event.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} target_tid SEC(".maps");

SEC("raw_tp/sys_enter")
int on_enter(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 nr = ctx->args[1];
    if (nr != __NR_getpid && nr != __NR_gettid)
        return 0;

    __u32 key = 0;
    __u32 *tid = bpf_map_lookup_elem(&target_tid, &key);
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!tid || *tid != (__u32)pid_tgid)
        return 0;

    struct syscall_event event = { .pid_tgid = pid_tgid, .nr = nr };
    bpf_ringbuf_output(&events, &event, sizeof(event), 0);
    return 0;
}

// Keep observations outside the ring so we can inspect a full ring.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ring_stats);
} stats SEC(".maps");

SEC("raw_tp/sys_enter")
int on_reserve(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 nr = ctx->args[1];
    if (nr != __NR_getpid && nr != __NR_gettid && nr != __NR_getuid &&
        nr != __NR_getppid && nr != __NR_getgid && nr != __NR_getegid)
        return 0;

    __u32 key = 0;
    __u32 *tid = bpf_map_lookup_elem(&target_tid, &key);
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!tid || *tid != (__u32)pid_tgid)
        return 0;

    struct ring_stats *s = bpf_map_lookup_elem(&stats, &key);
    if (!s)
        return 0;
    if (nr == __NR_getppid) {
        s->size = bpf_ringbuf_query(&events, BPF_RB_RING_SIZE);
        s->available = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);
        s->consumer = bpf_ringbuf_query(&events, BPF_RB_CONS_POS);
        s->producer = bpf_ringbuf_query(&events, BPF_RB_PROD_POS);
        s->overwrite = bpf_ringbuf_query(&events, BPF_RB_OVERWRITE_POS);
        return 0;
    }

    if (nr == __NR_getuid || nr == __NR_getgid) {
        __u64 flags = nr == __NR_getgid ? BPF_RB_NO_WAKEUP : 0;
        struct sequence_event sample = { .pid_tgid = pid_tgid, .seq = s->sent };
        s->output_result = bpf_ringbuf_output(&events, &sample, sizeof(sample), flags);
        if (!s->output_result)
            s->sent++;
        return 0;
    }

    struct sequence_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        s->reserve_failed++;
        return 0;
    }
    event->pid_tgid = pid_tgid;
    event->seq = s->sent;
    if (nr == __NR_gettid) {
        bpf_ringbuf_discard(event, 0);
        s->discarded++;
    } else {
        bpf_ringbuf_submit(event, nr == __NR_getegid ? BPF_RB_FORCE_WAKEUP : 0);
        s->sent++;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";

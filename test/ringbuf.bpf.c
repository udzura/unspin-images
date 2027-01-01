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

char LICENSE[] SEC("license") = "GPL";

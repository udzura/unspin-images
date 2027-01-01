#include <asm/ptrace.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "trace.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct trace_state);
} state SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} events SEC(".maps");

static __always_inline struct trace_state *current_trace(void)
{
    __u32 key = 0;
    struct trace_state *s = bpf_map_lookup_elem(&state, &key);
    if (!s || !s->pid_tgid || s->pid_tgid != bpf_get_current_pid_tgid())
        return NULL;
    return s;
}

SEC("kprobe.multi")
int io_enter(struct pt_regs *ctx)
{
    struct trace_state *s = current_trace();
    if (!s)
        return 0;
    // Keep the outer call paired even if VFS is entered recursively.
    if (s->depth++) {
        s->dropped++;
        return 0;
    }

    s->op = bpf_get_attach_cookie(ctx);
    s->buf = PT_REGS_PARM2(ctx);
    s->count = PT_REGS_PARM3(ctx);
    const void *pos = (const void *)PT_REGS_PARM4(ctx);
    s->pos_status = pos ? bpf_probe_read_kernel(&s->pos, sizeof(s->pos), pos) : 1;
    s->start_ns = bpf_ktime_get_ns();
    return 0;
}

SEC("kretprobe.multi")
int io_return(struct pt_regs *ctx)
{
    struct trace_state *s = current_trace();
    if (!s || !s->depth || --s->depth)
        return 0;
    __u64 duration = bpf_ktime_get_ns() - s->start_ns;
    if (bpf_get_attach_cookie(ctx) != s->op) {
        s->dropped++;
        return 0;
    }
    struct io_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        s->dropped++;
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    __s64 result = (__s64)PT_REGS_RC(ctx);
    event->pid_tgid = s->pid_tgid;
    event->duration_ns = duration;
    event->op = s->op;
    event->count = s->count;
    event->result = result;
    event->pos_status = s->pos_status;
    if (!s->pos_status)
        event->pos = s->pos;

    // On a short read, the rest of the user buffer contains unrelated data.
    if (s->preview && result > 0) {
        __u64 n = result;
        if (n > s->count)
            n = s->count;
        if (n > sizeof(event->data))
            n = sizeof(event->data);
        int rc = bpf_probe_read_user(event->data, n, (const void *)s->buf);
        event->data_len = rc < 0 ? rc : (int)n;
    }
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";

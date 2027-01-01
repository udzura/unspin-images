// Optional guest check linked against stock libbpf 1.5 or newer.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <err.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "ringbuf_event.h"

static int unexpected_sample(void *ctx, void *data, size_t size)
{
    (void)ctx;
    (void)data;
    errx(1, "unexpected %zu-byte sample on empty ring", size);
}

// Embed the unmodified Clang ELF so the guest only needs one executable.
static const unsigned char bpf_elf[] = {
#embed "ringbuf.bpf.o"
};

struct receiver {
    __u64 pid_tgid;
    unsigned int received;
};

static int receive_event(void *ctx, void *data, size_t size)
{
    struct receiver *rx = ctx;
    const struct syscall_event *event = data;
    unsigned int nr = rx->received % 2 ? SYS_gettid : SYS_getpid;
    if (size != sizeof(*event)) errx(1, "unexpected event size %zu", size);
    if (event->pid_tgid != rx->pid_tgid || event->nr != nr)
        errx(1, "event %u: unexpected pid_tgid %llu or syscall %llu",
             rx->received, event->pid_tgid, event->nr);
    rx->received++;
    return 0;
}

static void check_output(void)
{
    struct bpf_object *obj = bpf_object__open_mem(bpf_elf, sizeof(bpf_elf), NULL);
    if (!obj) err(1, "bpf_object__open_mem");
    if (bpf_object__load(obj)) err(1, "bpf_object__load");
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "on_enter");
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int target = bpf_object__find_map_fd_by_name(obj, "target_tid");
    if (!prog || events < 0 || target < 0) errx(1, "missing program or map");

    __u32 key = 0, tid = syscall(SYS_gettid);
    struct receiver rx = { .pid_tgid = ((__u64)getpid() << 32) | tid };
    struct ring_buffer *rb = ring_buffer__new(events, receive_event, &rx, NULL);
    if (!rb) err(1, "ring_buffer__new");
    struct ring *ring = ring_buffer__ring(rb, 0);
    if (!ring || ring__size(ring) != 4096) errx(1, "expected a 4 KiB events ring");
    struct bpf_link *link = bpf_program__attach(prog);
    if (!link) err(1, "attach raw_tp/sys_enter");

    syscall(SYS_getpid); // No TID selected yet.
    if (bpf_map_update_elem(target, &key, &tid, BPF_ANY)) err(1, "set target_tid");
    syscall(SYS_getuid); // Selected thread, unrelated syscall.
    if (ring_buffer__consume(rb) != 0) errx(1, "unexpected unfiltered sample");

    // The 24-byte records straddle 4096 and 8192. Drain each batch before
    // the ring fills, checking both the wrapped bytes and the event order.
    enum { BATCH = 32, TOTAL = 384 };
    for (int n = 0; n < TOTAL; n += BATCH) {
        for (int i = 0; i < BATCH / 2; i++) {
            syscall(SYS_getpid);
            syscall(SYS_gettid);
        }
        int got = ring_buffer__consume(rb);
        if (got != BATCH) errx(1, "after %d events, consumed %d of %d", n, got, BATCH);
    }
    size_t bytes = TOTAL * (BPF_RINGBUF_HDR_SZ + sizeof(struct syscall_event));
    if (rx.received != TOTAL || ring__producer_pos(ring) != bytes ||
        ring__consumer_pos(ring) != bytes)
        errx(1, "received %u events, positions %lu/%lu", rx.received,
             ring__consumer_pos(ring), ring__producer_pos(ring));
    if (bpf_link__destroy(link)) err(1, "detach raw_tp/sys_enter");
    syscall(SYS_getpid);
    if (ring_buffer__consume(rb) != 0) errx(1, "unexpected sample after detach");
    ring_buffer__free(rb);
    bpf_object__close(obj);
    printf("raw_tp/sys_enter: libbpf received %u ordered getpid/gettid events for TID %u "
           "(%zu bytes), verified wraparound, filtering and detach\n", rx.received, tid, bytes);
}

int main(void)
{
    size_t page = getpagesize();
    for (size_t size = page; size <= 16 * page; size *= 2) {
        int fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "events", 0, 0, size, NULL);
        if (fd < 0) err(1, "bpf_map_create(%zu)", size);

        struct ring_buffer *rb = ring_buffer__new(fd, unexpected_sample, NULL, NULL);
        if (!rb) err(1, "ring_buffer__new(%zu)", size);
        struct ring *ring = ring_buffer__ring(rb, 0);
        if (!ring || ring__map_fd(ring) != fd || ring__size(ring) != size ||
            ring__consumer_pos(ring) || ring__producer_pos(ring))
            errx(1, "invalid initial ring state for %zu bytes", size);
        if (ring_buffer__epoll_fd(rb) < 0 || ring_buffer__consume(rb) ||
            ring_buffer__poll(rb, 0))
            errx(1, "expected empty ring for %zu bytes", size);
        ring_buffer__free(rb);
        if (close(fd)) err(1, "close ringbuf");
        printf("libbpf %s: %zu bytes, ring_buffer__new, empty consume/poll, free OK\n",
               libbpf_version_string(), size);
    }
    check_output();
    return 0;
}

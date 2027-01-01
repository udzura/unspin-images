// Optional guest check linked against stock libbpf 1.5 or newer.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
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

static struct bpf_object *load_object(void)
{
    struct bpf_object *obj = bpf_object__open_mem(bpf_elf, sizeof(bpf_elf), NULL);
    if (!obj) err(1, "bpf_object__open_mem");
    if (bpf_object__load(obj)) err(1, "bpf_object__load");
    return obj;
}

static void check_output(void)
{
    struct bpf_object *obj = load_object();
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

static int receive_sequence(void *ctx, void *data, size_t size)
{
    struct receiver *rx = ctx;
    const struct sequence_event *event = data;
    if (size != sizeof(*event) || event->pid_tgid != rx->pid_tgid || event->seq != rx->received)
        errx(1, "missing or corrupt ringbuf event %u", rx->received);
    rx->received++;
    return 0;
}

// No other thread produces or consumes while the BPF program samples the ring.
static struct ring_stats check_query(int fd, struct ring *ring, size_t consumer, size_t producer)
{
    __u32 key = 0;
    struct ring_stats s;
    if (syscall(SYS_getppid) < 0 || bpf_map_lookup_elem(fd, &key, &s))
        err(1, "read ringbuf query results");
    if (s.size != 4096 || s.consumer != consumer || s.producer != producer ||
        s.available != producer - consumer || s.overwrite ||
        s.size != ring__size(ring) || s.available != ring__avail_data_size(ring) ||
        s.consumer != ring__consumer_pos(ring) || s.producer != ring__producer_pos(ring))
        errx(1, "ringbuf query: size %llu, available %llu, positions %llu/%llu, expected %zu/%zu",
             s.size, s.available, s.consumer, s.producer, consumer, producer);
    return s;
}

static void check_reserve(void)
{
    // Load a fresh object so the ring starts at offset zero.
    struct bpf_object *obj = load_object();
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "on_reserve");
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int target = bpf_object__find_map_fd_by_name(obj, "target_tid");
    int stats = bpf_object__find_map_fd_by_name(obj, "stats");
    if (!prog || events < 0 || target < 0 || stats < 0) errx(1, "missing reserve program or map");

    __u32 key = 0, tid = syscall(SYS_gettid);
    struct receiver rx = { .pid_tgid = ((__u64)getpid() << 32) | tid };
    struct ring_buffer *rb = ring_buffer__new(events, receive_sequence, &rx, NULL);
    if (!rb) err(1, "ring_buffer__new");
    struct ring *ring = ring_buffer__ring(rb, 0);
    if (!ring) err(1, "ring_buffer__ring");
    struct bpf_link *link = bpf_program__attach(prog);
    if (!link) err(1, "attach reserve program");
    if (bpf_map_update_elem(target, &key, &tid, BPF_ANY)) err(1, "set target_tid");

    enum { RECORD = BPF_RINGBUF_HDR_SZ + sizeof(struct sequence_event),
           COUNT = (4096 - 1) / RECORD, FULL = COUNT * RECORD };
    check_query(stats, ring, 0, 0);
    for (int i = 0; i < COUNT; i++) syscall(SYS_getpid);
    struct ring_stats s = check_query(stats, ring, 0, FULL);
    if (s.sent != COUNT || s.reserve_failed) errx(1, "ring filled too early");

    syscall(SYS_getpid); // reserve must return NULL.
    syscall(SYS_getuid); // output must fail for the same record size.
    s = check_query(stats, ring, 0, FULL);
    if (s.sent != COUNT || s.reserve_failed != 1 || s.output_result != -EAGAIN)
        errx(1, "full ring: sent %u, failed reserves %u, output %d",
             s.sent, s.reserve_failed, s.output_result);

    // Free one slot, then submit across the physical end without losing any unread sample.
    if (ring_buffer__consume_n(rb, 1) != 1) errx(1, "expected one record");
    check_query(stats, ring, RECORD, FULL);
    syscall(SYS_getpid);
    size_t end = FULL + RECORD;
    s = check_query(stats, ring, RECORD, end);
    if (s.sent != COUNT + 1 || s.reserve_failed != 1 ||
        ring_buffer__consume(rb) != COUNT || rx.received != COUNT + 1)
        errx(1, "failed to refill and drain ring in order");
    check_query(stats, ring, end, end);

    // A discard still occupies space until the reader advances past it.
    syscall(SYS_gettid);
    s = check_query(stats, ring, end, end + RECORD);
    if (s.discarded != 1 || ring_buffer__consume(rb) != 0 || rx.received != COUNT + 1)
        errx(1, "discarded record reached callback or failed to reserve");
    end += RECORD;
    check_query(stats, ring, end, end);

    syscall(SYS_getuid);
    s = check_query(stats, ring, end, end + RECORD);
    if (s.output_result || s.sent != COUNT + 2 || ring_buffer__consume(rb) != 1 ||
        rx.received != COUNT + 2)
        errx(1, "output did not recover after drain");
    end += RECORD;
    check_query(stats, ring, end, end);
    if (bpf_link__destroy(link)) err(1, "detach reserve program");
    ring_buffer__free(rb);
    bpf_object__close(obj);
    printf("ringbuf: %d records (%d bytes), reserve NULL, output -EAGAIN, "
           "refill, ordered wraparound, discard and query OK\n", COUNT, FULL);
}

static long monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) err(1, "clock_gettime");
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// The guest's arm64 musl implements epoll_wait with epoll_pwait. Wait for
// the reader to block on this exact epoll FD before triggering the probe.
static int waiting_in_epoll(pid_t pid, int epfd)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/syscall", pid);
    long deadline = monotonic_ms() + 1000;
    do {
        FILE *file = fopen(path, "r");
        if (!file) return 0;
        int nr;
        unsigned long fd;
        int fields = fscanf(file, "%d %lx", &nr, &fd);
        fclose(file);
        if (fields == 2 && nr == SYS_epoll_pwait && fd == (unsigned long)epfd)
            return 1;
        usleep(1000);
    } while (monotonic_ms() < deadline);
    return 0;
}

// Each case starts with a new ring and epoll instance, with no earlier
// notification pending. Only the parent produces, only the child polls.
static void check_poll(const char *name, int first, int second, unsigned int delivered,
                       unsigned int pending)
{
    struct bpf_object *obj = load_object();
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "on_reserve");
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int target = bpf_object__find_map_fd_by_name(obj, "target_tid");
    if (!prog || events < 0 || target < 0) errx(1, "missing poll program or map");

    __u32 key = 0, tid = syscall(SYS_gettid);
    struct receiver rx = { .pid_tgid = ((__u64)getpid() << 32) | tid };
    struct ring_buffer *rb = ring_buffer__new(events, receive_sequence, &rx, NULL);
    if (!rb) err(1, "ring_buffer__new");
    struct ring *ring = ring_buffer__ring(rb, 0);
    if (!ring) err(1, "ring_buffer__ring");
    struct bpf_link *link = bpf_program__attach(prog);
    if (!link) err(1, "attach poll program");

    fflush(stdout);
    pid_t child = fork();
    if (child < 0) err(1, "fork poll reader");
    if (!child) {
        int expect_timeout = !first || pending;
        int timeout = expect_timeout ? 250 : 3000;
        long start = monotonic_ms();
        int n = ring_buffer__poll(rb, timeout);
        long elapsed = monotonic_ms() - start;
        // A discard wakes the reader with zero samples. Distinguish this
        // from a timeout, and ensure silent sends leave the reader asleep.
        if (n != (int)delivered || rx.received != delivered ||
            (expect_timeout ? elapsed < timeout - 1 : elapsed >= timeout - 100)) {
            warnx("%s: poll returned %d, callbacks %u after %ld ms", name, n, rx.received, elapsed);
            _exit(1);
        }
        dprintf(STDOUT_FILENO, "ringbuf poll: %s returned %d after %ld ms, %u pending\n",
                name, n, elapsed, pending);
        _exit(0);
    }

    size_t record = BPF_RINGBUF_HDR_SZ + sizeof(struct sequence_event);
    int epfd = ring_buffer__epoll_fd(rb);
    int waiting = waiting_in_epoll(child, epfd);
    if (waiting && first) {
        if (bpf_map_update_elem(target, &key, &tid, BPF_ANY)) err(1, "set target_tid");
        syscall(first);
        // Ensure the first, silent record is pending while the reader is
        // still blocked, before contrasting adaptive and forced wakeups.
        if (first == SYS_getgid)
            waiting = ring__avail_data_size(ring) == record && waiting_in_epoll(child, epfd);
        if (waiting && second) syscall(second);
    }
    int status;
    if (waitpid(child, &status, 0) != child) err(1, "waitpid");
    if (!waiting || !WIFEXITED(status) || WEXITSTATUS(status))
        errx(1, "%s: reader failed or never blocked on epoll", name);
    if (bpf_link__destroy(link)) err(1, "detach poll program");

    size_t produced = (first != 0) + (second != 0);
    if (ring__producer_pos(ring) != produced * record ||
        ring__avail_data_size(ring) != pending * record ||
        ring_buffer__consume(rb) != (int)pending || rx.received != pending ||
        ring__avail_data_size(ring))
        errx(1, "%s: incorrect pending or duplicate events", name);
    ring_buffer__free(rb);
    bpf_object__close(obj);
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
    check_reserve();
    check_poll("empty", 0, 0, 0, 0);
    check_poll("output", SYS_getuid, 0, 1, 0);
    check_poll("submit", SYS_getpid, 0, 1, 0);
    check_poll("discard", SYS_gettid, 0, 0, 0);
    check_poll("NO_WAKEUP", SYS_getgid, 0, 0, 1);
    check_poll("NO_WAKEUP + adaptive", SYS_getgid, SYS_getpid, 0, 2);
    check_poll("NO_WAKEUP + FORCE_WAKEUP", SYS_getgid, SYS_getegid, 2, 0);
    return 0;
}

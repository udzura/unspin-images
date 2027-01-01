// Check the mmap ABI without needing a producer or a userspace BPF library.
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int create_ring(enum bpf_map_type type, unsigned int size, unsigned int flags)
{
    union bpf_attr attr = {
        .map_type = type, .max_entries = size, .map_flags = flags,
    };
    return syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
}

static uint64_t page_frame(int pagemap, const void *addr, size_t page)
{
    uint64_t entry;
    off_t off = (uintptr_t)addr / page * sizeof(entry);
    if (pread(pagemap, &entry, sizeof(entry), off) != sizeof(entry))
        err(1, "read /proc/self/pagemap");
    uint64_t frame = entry & ((1ULL << 55) - 1);
    if (!(entry & (1ULL << 63)) || !frame)
        errx(1, "missing ringbuf page or hidden page frame");
    return frame;
}

static void reject_mapping(int fd, off_t off, size_t size, int prot, int expected)
{
    if (mmap(NULL, size, prot, MAP_SHARED, fd, off) != MAP_FAILED || errno != expected)
        errx(1, "unexpected ringbuf mapping result at offset %lld, size %zu", (long long)off, size);
}

// A non-NULL reservation must be submitted or discarded on every exit path.
static void check_reservation_lifetime(int fd)
{
    struct bpf_insn insns[] = {
        { BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, fd },
        { 0, 0, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 16 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 0 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ringbuf_reserve },
        { BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 1, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 0 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ringbuf_discard },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    char log[8192] = {0};
    union bpf_attr load = {
        .prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT, .license = (uintptr_t)"GPL",
        .insns = (uintptr_t)insns, .insn_cnt = sizeof(insns) / sizeof(insns[0]),
        .log_level = 1, .log_buf = (uintptr_t)log, .log_size = sizeof(log),
    };
    int prog = syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load));
    if (prog < 0) err(1, "load ringbuf reserve/discard: %s", log);
    close(prog);

    insns[8] = insns[9]; // Replace discard with a move, leaking the reservation.
    if (syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load)) >= 0 ||
        errno != EINVAL || !strstr(log, "Unreleased reference"))
        errx(1, "expected verifier rejection of unreleased reservation: %s", log);
    puts("ringbuf: verifier accepted reserve/discard and rejected an unreleased reservation");
}

int check_ringbuf(void)
{
    const size_t page = getpagesize(), size = 2 * page;
    const int rw = PROT_READ | PROT_WRITE;
    if (create_ring(BPF_MAP_TYPE_RINGBUF, 3 * page, 0) >= 0 || errno != EINVAL)
        errx(1, "expected invalid ring size");
    if (create_ring(BPF_MAP_TYPE_RINGBUF, 32 * page, 0) >= 0 || errno != E2BIG)
        errx(1, "expected oversized ring rejection");
    if (create_ring(BPF_MAP_TYPE_USER_RINGBUF, size, 0) >= 0 || errno != EOPNOTSUPP)
        errx(1, "unexpected user ring support");
    if (create_ring(BPF_MAP_TYPE_RINGBUF, size, BPF_F_RB_OVERWRITE) >= 0 || errno != EOPNOTSUPP)
        errx(1, "unexpected overwrite support");

    int fd = create_ring(BPF_MAP_TYPE_RINGBUF, size, 0);
    if (fd < 0) err(1, "BPF_MAP_TYPE_RINGBUF");
    check_reservation_lifetime(fd);
    reject_mapping(fd, 0, page * 2, rw, EPERM);
    reject_mapping(fd, page, page, rw, EPERM);
    reject_mapping(fd, 2 * page, page, rw, EPERM);
    reject_mapping(fd, 2 * page + size, page, rw, EPERM);
    reject_mapping(fd, page, 2 * page + 2 * size, PROT_READ, EINVAL);
    reject_mapping(fd, 2 * page + 2 * size, page, PROT_READ, EINVAL);

    uint64_t *consumer = mmap(NULL, page, rw, MAP_SHARED, fd, 0);
    if (consumer == MAP_FAILED) err(1, "ringbuf consumer mmap");
    size_t len = page + 2 * size;
    const char *producer = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, page);
    if (producer == MAP_FAILED) err(1, "ringbuf producer mmap");
    if (*consumer || *(const uint64_t *)producer) errx(1, "nonzero initial positions");
    if (mprotect((void *)producer, len, rw) == 0 || errno != EACCES)
        errx(1, "expected read-only producer and data");

    // Zero-filled independent pages would look identical. Compare actual PFNs.
    const char *data = producer + page;
    const char *last = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, page + 2 * size);
    if (last == MAP_FAILED) err(1, "partial ringbuf mmap");
    if (close(fd)) err(1, "close mapped ringbuf");
    int pm = open("/proc/self/pagemap", O_RDONLY);
    if (pm < 0) err(1, "open pagemap");
    uint64_t cons = page_frame(pm, consumer, page);
    uint64_t prod = page_frame(pm, producer, page);
    uint64_t first = page_frame(pm, data, page);
    uint64_t second = page_frame(pm, data + page, page);
    if (cons == prod || cons == first || cons == second || prod == first ||
        prod == second || first == second)
        errx(1, "overlapping position and data pages");
    if (first != page_frame(pm, data + size, page) ||
        second != page_frame(pm, data + size + page, page) ||
        second != page_frame(pm, last, page))
        errx(1, "expected two aliases for each ringbuf data page");
    close(pm);
    if (munmap((void *)last, page) || munmap((void *)producer, len) || munmap(consumer, page))
        err(1, "ringbuf munmap");
    puts("ringbuf: verified guest page aliases, partial mmap, permissions and size limits");
    return 0;
}

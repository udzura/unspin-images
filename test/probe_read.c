// Trace only writes issued by this thread. Use the same program with both APIs.
#define _GNU_SOURCE
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

enum source { USER_BUF, KERNEL_POS, SOURCES };
enum mode { NORMAL, INVALID, EMPTY, OVERSIZE };
struct result {
    uint64_t hits;
    int64_t rc;
    uint64_t value;
};

static int load_reader(int map, int multi, enum source key, enum mode mode)
{
    // vfs_write(file, user buffer, count, kernel pointer to the file position).
    int helper = key == USER_BUF ? BPF_FUNC_probe_read_user : BPF_FUNC_probe_read_kernel;
    int size = mode == EMPTY ? 0 : mode == OVERSIZE ? 9 : 8;
    struct bpf_insn src = { BPF_ALU64 | BPF_MOV | BPF_X, 3, 6, 0, 0 };
    if (mode == INVALID)
        src = (struct bpf_insn){ BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, -1 };
    struct bpf_insn program[] = {
        { BPF_LDX | BPF_MEM | BPF_DW, 6, 1, key == USER_BUF ? 8 : 24, 0 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_pid_tgid },
        { BPF_JMP32 | BPF_JNE | BPF_K, 0, 0, 19, gettid() },
        { BPF_ST | BPF_MEM | BPF_W, 10, 0, -12, key },
        { BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map },
        { 0, 0, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0 },
        { BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -12 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem },
        { BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 12, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0 },
        // A sentinel detects incomplete clearing on fault and writes on a zero-size call.
        { BPF_ST | BPF_MEM | BPF_DW, 10, 0, -8, -1 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 1, 10, 0, 0 },
        { BPF_ALU64 | BPF_ADD | BPF_K, 1, 0, 0, -8 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, size },
        src,
        { BPF_JMP | BPF_CALL, 0, 0, 0, helper },
        { BPF_STX | BPF_MEM | BPF_DW, 7, 0, offsetof(struct result, rc), 0 },
        { BPF_LDX | BPF_MEM | BPF_DW, 0, 10, -8, 0 },
        { BPF_STX | BPF_MEM | BPF_DW, 7, 0, offsetof(struct result, value), 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1 },
        { BPF_STX | BPF_ATOMIC | BPF_DW, 7, 0, offsetof(struct result, hits), BPF_ADD },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    static char log[16384];
    union bpf_attr attr = {
        .prog_type = multi ? BPF_PROG_TYPE_KPROBE : BPF_PROG_TYPE_RAW_TRACEPOINT,
        .expected_attach_type = multi ? BPF_TRACE_KPROBE_MULTI : 0,
        .insn_cnt = sizeof(program) / sizeof(program[0]), .insns = (uintptr_t)program,
        .license = (uintptr_t)"GPL", .log_level = 1, .log_size = sizeof(log), .log_buf = (uintptr_t)log,
    };
    if (mode == NORMAL) {
        attr.license = (uintptr_t)"Proprietary";
        if (syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr)) >= 0 || errno != EINVAL ||
            !strstr(log, "GPL-restricted"))
            errx(1, "expected GPL restriction for helper %d: %s", helper, log);
        attr.license = (uintptr_t)"GPL";
    }
    int prog = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (mode == OVERSIZE) {
        // Only eight writable bytes remain between the destination and fp.
        if (prog >= 0 || errno != EINVAL || !strstr(log, "invalid write to stack"))
            errx(1, "expected verifier rejection for helper %d: %s", helper, log);
        return -1;
    }
    if (prog < 0) err(1, "BPF_PROG_LOAD helper %d: %s", helper, log);
    return prog;
}

static int watch_write(int map, int multi, enum source key, enum mode mode)
{
    int prog = load_reader(map, multi, key, mode);
    const char *sym = "vfs_write";
    union bpf_attr attr = {0};
    int link;
    if (multi) {
        attr.link_create.prog_fd = prog;
        attr.link_create.attach_type = BPF_TRACE_KPROBE_MULTI;
        attr.link_create.kprobe_multi.syms = (uintptr_t)&sym;
        attr.link_create.kprobe_multi.cnt = 1;
        link = syscall(SYS_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
    } else {
        attr.raw_tracepoint.name = (uintptr_t)"wasm_fentry_vfs_write";
        attr.raw_tracepoint.prog_fd = prog;
        link = syscall(SYS_bpf, BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
    }
    if (link < 0) err(1, "attach vfs_write reader");
    close(prog);
    return link;
}

static void expect(int map, uint32_t key, uint64_t hits, int64_t rc, uint64_t value)
{
    struct result got;
    union bpf_attr attr = {
        .map_fd = map, .key = (uintptr_t)&key, .value = (uintptr_t)&got,
    };
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) < 0)
        err(1, "BPF_MAP_LOOKUP_ELEM");
    if (got.hits != hits || got.rc != rc || got.value != value)
        errx(1, "probe_read_%s: hits=%" PRIu64 " rc=%" PRId64 " value=%#" PRIx64,
             key == USER_BUF ? "user" : "kernel", got.hits, got.rc, got.value);
}

static void check_readers(int multi, int fd, int sink, char *pages, size_t page)
{
    union bpf_attr attr = {
        .map_type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(uint32_t),
        .value_size = sizeof(struct result), .max_entries = SOURCES,
    };
    int map = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (map < 0) err(1, "create probe read map");
    load_reader(map, multi, USER_BUF, OVERSIZE);
    load_reader(map, multi, KERNEL_POS, OVERSIZE);
    const uint64_t marker = UINT64_C(0xdeadbeef12345678);
    char *buf = pages + page - 3;
    memcpy(buf, &marker, sizeof(marker));
    int user = watch_write(map, multi, USER_BUF, NORMAL);
    int kernel = watch_write(map, multi, KERNEL_POS, NORMAL);
    if (lseek(fd, 123, SEEK_SET) != 123 || write(fd, buf, 8) != 8) err(1, "write test data");
    expect(map, USER_BUF, 1, 0, marker);
    expect(map, KERNEL_POS, 1, 0, 123);
    close(kernel);

    // /dev/null never consumes the data. Only the helper tries to access page two.
    if (mprotect(pages + page, page, PROT_NONE)) err(1, "protect");
    if (write(sink, buf, 8) != 8) err(1, "write to /dev/null");
    expect(map, USER_BUF, 2, -EFAULT, 0);
    if (mprotect(pages + page, page, PROT_READ | PROT_WRITE)) err(1, "unprotect");
    close(user);

    for (int mode = INVALID; mode <= EMPTY; mode++) {
        user = watch_write(map, multi, USER_BUF, mode);
        kernel = watch_write(map, multi, KERNEL_POS, mode);
        if (write(fd, buf, 8) != 8) err(1, "write");
        close(user);
        close(kernel);
        int rc = mode == INVALID ? -EFAULT : 0;
        uint64_t value = mode == INVALID ? 0 : UINT64_MAX;
        expect(map, USER_BUF, 2 + mode, rc, value);
        expect(map, KERNEL_POS, 1 + mode, rc, value);
    }
    close(map);
    printf("probe_read (%s): user bytes, kernel position, faults, zero size, bounds and GPL checks passed\n",
           multi ? "kprobe.multi" : "raw_tp");
}

// A feature check must obtain a normal program FD, but never an event link.
static void check_tracepoint_load(void)
{
    struct bpf_insn program[] = {
        { BPF_ALU64 | BPF_MOV | BPF_X, 1, 10, 0, 0 },
        { BPF_ALU64 | BPF_ADD | BPF_K, 1, 0, 0, -8 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 8 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 0 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_probe_read_kernel },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    union bpf_attr load = {
        .prog_type = BPF_PROG_TYPE_TRACEPOINT, .license = (uintptr_t)"GPL",
        .insns = (uintptr_t)program, .insn_cnt = sizeof(program) / sizeof(program[0]),
    };
    int prog = syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load));
    if (prog < 0) err(1, "tracepoint probe_read_kernel feature check");
    struct bpf_prog_info info = {0};
    union bpf_attr get = {
        .info = { .bpf_fd = prog, .info_len = sizeof(info), .info = (uintptr_t)&info },
    };
    if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &get, sizeof(get)) < 0)
        err(1, "tracepoint program info");
    if (info.type != BPF_PROG_TYPE_TRACEPOINT || !info.id)
        errx(1, "invalid tracepoint program info");

    union bpf_attr perf = {
        .link_create = { .prog_fd = prog, .attach_type = BPF_PERF_EVENT },
    };
    if (syscall(SYS_bpf, BPF_LINK_CREATE, &perf, sizeof(perf)) >= 0 || errno != EOPNOTSUPP)
        errx(1, "expected unsupported tracepoint attachment");
    union bpf_attr raw = {
        .raw_tracepoint = { .prog_fd = prog, .name = (uintptr_t)"sys_enter" },
    };
    if (syscall(SYS_bpf, BPF_RAW_TRACEPOINT_OPEN, &raw, sizeof(raw)) >= 0 || errno != EINVAL)
        errx(1, "expected raw tracepoint type mismatch");
    union bpf_attr run = { .test.prog_fd = prog };
    if (syscall(SYS_bpf, BPF_PROG_TEST_RUN, &run, sizeof(run)) >= 0)
        errx(1, "unexpected tracepoint program execution");
    if (close(prog)) err(1, "close tracepoint program");

    program[4].imm = BPF_FUNC_probe_read_user;
    prog = syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load));
    if (prog < 0) err(1, "tracepoint probe_read_user feature check");
    close(prog);
    load.license = (uintptr_t)"Proprietary";
    if (syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load)) >= 0 || errno != EINVAL)
        errx(1, "expected GPL restriction on tracepoint helper");
    load.license = (uintptr_t)"GPL";
    load.expected_attach_type = BPF_TRACE_KPROBE_MULTI;
    if (syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load)) >= 0 || errno != EINVAL)
        errx(1, "unexpected tracepoint attach type accepted");
    load.expected_attach_type = 0;
    program[4].imm = BPF_FUNC_probe_read;
    if (syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load)) >= 0 || errno != EINVAL)
        errx(1, "unexpected legacy probe_read support");

    program[0] = (struct bpf_insn){ BPF_LDX | BPF_MEM | BPF_DW, 0, 1, 8, 0 };
    program[1] = (struct bpf_insn){ BPF_JMP | BPF_EXIT, 0, 0, 0, 0 };
    load.insn_cnt = 2;
    if (syscall(SYS_bpf, BPF_PROG_LOAD, &load, sizeof(load)) >= 0 || errno != EACCES)
        errx(1, "unexpected tracepoint context access");
    puts("tracepoint: verified both probe_read helpers, refused context access, attachment and test run");
}

int check_probe_read(void)
{
    check_tracepoint_load();
    char path[] = "/tmp/probe-read-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || unlink(path)) err(1, "test file");
    int sink = open("/dev/null", O_WRONLY);
    if (sink < 0) err(1, "/dev/null");
    size_t page = getpagesize();
    char *pages = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) err(1, "mmap");
    check_readers(0, fd, sink, pages, page);
    check_readers(1, fd, sink, pages, page);
    munmap(pages, 2 * page);
    close(sink);
    close(fd);
    return 0;
}

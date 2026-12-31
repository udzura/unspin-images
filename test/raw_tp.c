// Count only this thread's write(2) calls on the guest-wide sys_enter hook.
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static void expect_load_rejected(enum bpf_prog_type type, uint32_t flags)
{
    // Return zero without touching the context or calling any helper.
    struct bpf_insn program[] = {
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    union bpf_attr attr = {
        .prog_type = type, .prog_flags = flags,
        .insn_cnt = sizeof(program) / sizeof(program[0]),
        .insns = (uintptr_t)program,
        .license = (uintptr_t)"GPL",
    };
    if (syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr)) >= 0)
        errx(1, "unexpected BPF_PROG_LOAD success for type %u flags %#x", type, flags);
    if (errno != EINVAL)
        err(1, "expected EINVAL for type %u flags %#x", type, flags);
}

static int load_counter(int counter, int offset)
{
    // sys_enter args[1] is the syscall number. The low half of pid_tgid is the TID.
    struct bpf_insn program[] = {
        { BPF_LDX | BPF_MEM | BPF_DW, 2, 1, offset, 0 },
        { BPF_JMP | BPF_JNE | BPF_K, 2, 0, 11, SYS_write },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_pid_tgid },
        { BPF_JMP32 | BPF_JNE | BPF_K, 0, 0, 9, syscall(SYS_gettid) },

        // Increment counter[0] if found.
        { BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0 },
        { BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, counter },
        { 0, 0, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0 },
        { BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem },
        { BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1 },
        { BPF_STX | BPF_ATOMIC | BPF_DW, 0, 1, 0, BPF_ADD },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    static char log[16384];
    union bpf_attr attr = {
        .prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT,
        .insn_cnt = sizeof(program) / sizeof(program[0]),
        .insns = (uintptr_t)program,
        .license = (uintptr_t)"GPL",
        .log_level = 1,
        .log_size = sizeof(log),
        .log_buf = (uintptr_t)log,
    };
    int fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0)
        err(1, "BPF_PROG_LOAD raw_tp (verifier log: %s)", log);
    return fd;
}

static int attach(int prog, const char *name)
{
    union bpf_attr attr = {
        .raw_tracepoint = { .name = (uintptr_t)name, .prog_fd = prog },
    };
    return syscall(SYS_bpf, BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
}

static uint64_t sample(int counter)
{
    uint32_t key = 0;
    uint64_t value;
    union bpf_attr attr = {
        .map_fd = counter, .key = (uintptr_t)&key, .value = (uintptr_t)&value,
    };
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) < 0)
        err(1, "BPF_MAP_LOOKUP_ELEM");
    return value;
}

static void check_write(int sink, int counter, uint64_t expected)
{
    if (syscall(SYS_write, sink, "x", 1) != 1) err(1, "write /dev/null");
    uint64_t actual = sample(counter);
    if (actual != expected)
        errx(1, "raw_tp/sys_enter: expected %" PRIu64 ", got %" PRIu64, expected, actual);
}

int check_raw_tp(int counter)
{
    expect_load_rejected(BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_F_SLEEPABLE);
    expect_load_rejected(BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, 0);
    expect_load_rejected(BPF_PROG_TYPE_TRACEPOINT, 0);
    puts("BPF_PROG_LOAD: rejected sleepable raw_tp, writable raw_tp and regular tracepoint");

    // The name and argument count become known at attach time.
    int bad = load_counter(counter, 16);
    if (attach(bad, "sys_enter") >= 0) errx(1, "sys_enter accepted args[2]");
    if (errno != EINVAL) err(1, "expected EINVAL for args[2]");
    close(bad);

    int prog = load_counter(counter, 8);
    if (attach(prog, "sys_exit") >= 0) errx(1, "unexpectedly attached to sys_exit");
    if (errno != ENOENT) err(1, "expected ENOENT for sys_exit");

    int sink = open("/dev/null", O_RDWR);
    if (sink < 0) err(1, "open /dev/null");
    uint64_t start = sample(counter);
    check_write(sink, counter, start);
    int link = attach(prog, "sys_enter");
    if (link < 0) err(1, "BPF_RAW_TRACEPOINT_OPEN sys_enter");
    close(prog);

    // No logging until we close the link: it could itself call write(2).
    check_write(sink, counter, start + 1);
    char byte;
    if (syscall(SYS_read, sink, &byte, 1) != 0) err(1, "read /dev/null");
    if (sample(counter) != start + 1) errx(1, "read changed write count");

    // sys_enter must also see attempts that fail before reaching the VFS.
    if (syscall(SYS_write, -1, "x", 1) != -1 || errno != EBADF) errx(1, "expected EBADF");
    if (sample(counter) != start + 2) errx(1, "failed write was not counted");
    if (close(link) < 0) err(1, "close raw_tp link");
    check_write(sink, counter, start + 2);
    close(sink);
    puts("raw_tp/sys_enter: counted successful and failed writes while attached, rejected sys_exit and args[2]");
    return 0;
}

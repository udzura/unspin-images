// Attach to real guest events. Only sys_enter writes to the user's pinned map.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum event {
    ENTER, LEAVE, EXEC, EXIT, LISTEN, BLOCK,
    READ_IN, READ_OUT, WRITE_IN, WRITE_OUT, CONNECT_IN, CONNECT_OUT, EVENT_COUNT
};
static const struct {
    const char *name;
    unsigned nargs;
} events[] = {
    [ENTER]  = { "sys_enter", 2 },
    [LEAVE]  = { "sys_exit", 2 },
    [EXEC]   = { "sched_process_exec", 3 },
    [EXIT]   = { "sched_process_exit", 2 },
    [LISTEN] = { "inet_sock_set_state", 3 },
    [BLOCK]  = { "block_rq_complete", 3 },
    [READ_IN]     = { "wasm_fentry_vfs_read", 4 },
    [READ_OUT]    = { "wasm_fexit_vfs_read", 5 },
    [WRITE_IN]    = { "wasm_fentry_vfs_write", 4 },
    [WRITE_OUT]   = { "wasm_fexit_vfs_write", 5 },
    [CONNECT_IN]  = { "wasm_fentry_tcp_v4_connect", 3 },
    [CONNECT_OUT] = { "wasm_fexit_tcp_v4_connect", 4 },
};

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

// Match args[arg] and the TID. Block completions may run on another task,
// so match the block status instead of the TID in that case.
static int load_counter(int map, enum event event, unsigned arg, int match, pid_t tid)
{
    struct bpf_insn get_tid = { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_pid_tgid };
    struct bpf_insn get_status = { BPF_LDX | BPF_MEM | BPF_DW, 0, 1, 8, 0 };
    struct bpf_insn program[] = {
        { BPF_LDX | BPF_MEM | BPF_DW, 2, 1, arg * sizeof(uint64_t), 0 },
        { BPF_JMP | BPF_JNE | BPF_K, 2, 0, 11, match },
        event == BLOCK ? get_status : get_tid,
        { BPF_JMP32 | BPF_JNE | BPF_K, 0, 0, 9, event == BLOCK ? 0 : tid },

        // Increment the event's own counter if found.
        { BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, event },
        { BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map },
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

static int watch(int map, enum event event, unsigned arg, int match, pid_t tid)
{
    int prog = load_counter(map, event, arg, match, tid);
    int link = attach(prog, events[event].name);
    if (link < 0) err(1, "BPF_RAW_TRACEPOINT_OPEN %s", events[event].name);
    close(prog);
    return link;
}

static uint64_t sample(int counter, uint32_t key)
{
    uint64_t value;
    union bpf_attr attr = {
        .map_fd = counter, .key = (uintptr_t)&key, .value = (uintptr_t)&value,
    };
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) < 0)
        err(1, "BPF_MAP_LOOKUP_ELEM");
    return value;
}

static void expect(int map, enum event event, uint64_t expected)
{
    uint64_t value = sample(map, event);
    if (value != expected)
        errx(1, "raw_tp/%s: expected %" PRIu64 ", got %" PRIu64,
             events[event].name, expected, value);
}

static void check_bounds(int map)
{
    for (unsigned i = 0; i < EVENT_COUNT; i++) {
        int bad = load_counter(map, i, events[i].nargs, 0, gettid());
        if (attach(bad, events[i].name) >= 0)
            errx(1, "%s accepted args[%u]", events[i].name, events[i].nargs);
        if (errno != EINVAL) err(1, "expected EINVAL for %s", events[i].name);
        close(bad);
    }
    int prog = load_counter(map, ENTER, 1, SYS_write, gettid());
    if (attach(prog, "sched_switch") >= 0) errx(1, "unexpectedly attached to sched_switch");
    if (errno != ENOENT) err(1, "expected ENOENT for sched_switch");
    close(prog);
    puts("raw_tp: rejected out-of-bounds arguments on all events and unknown sched_switch");
}

static void check_write(int sink, int counter, uint64_t expected)
{
    if (syscall(SYS_write, sink, "x", 1) != 1) err(1, "write /dev/null");
    expect(counter, ENTER, expected);
}

static void bad_write(void)
{
    if (syscall(SYS_write, -1, "x", 1) != -1 || errno != EBADF) errx(1, "expected EBADF");
}

static void check_syscalls(int counter, int map)
{
    int sink = open("/dev/null", O_RDWR);
    if (sink < 0) err(1, "open /dev/null");
    uint64_t start = sample(counter, ENTER);
    check_write(sink, counter, start);
    int enter = watch(counter, ENTER, 1, SYS_write, gettid());
    int leave = watch(map, LEAVE, 1, -EBADF, gettid());

    // No logging until we close the link: it could itself call write(2).
    check_write(sink, counter, start + 1);
    char byte;
    if (syscall(SYS_read, sink, &byte, 1) != 0) err(1, "read /dev/null");
    expect(counter, ENTER, start + 1);
    expect(map, LEAVE, 0);
    bad_write();
    expect(counter, ENTER, start + 2);
    expect(map, LEAVE, 1);

    // Closing one link must not disable the other.
    if (close(enter) < 0) err(1, "close sys_enter");
    check_write(sink, counter, start + 2);
    bad_write();
    expect(counter, ENTER, start + 2);
    expect(map, LEAVE, 2);
    if (close(leave) < 0) err(1, "close sys_exit");
    bad_write();
    expect(map, LEAVE, 2);
    close(sink);
    puts("raw_tp/sys_enter + sys_exit: counted write attempts and -EBADF returns independently");
}

static void short_read(int fds[2])
{
    char buf[7];
    if (write(fds[1], "x", 1) != 1) err(1, "write pipe");
    if (read(fds[0], buf, sizeof(buf)) != 1 || buf[0] != 'x') errx(1, "expected short pipe read");
}

static void check_vfs(int map)
{
    int fds[2];
    if (pipe(fds) < 0) err(1, "pipe");
    pid_t tid = gettid();
    int read_in = watch(map, READ_IN, 2, 7, tid);
    int read_out = watch(map, READ_OUT, 4, 1, tid);
    int write_in = watch(map, WRITE_IN, 2, 1, tid);
    int write_out = watch(map, WRITE_OUT, 4, -EBADF, tid);

    // The same errno at the syscall boundary can come from different layers.
    bad_write(); // Invalid FD, so vfs_write is never called.
    expect(map, WRITE_IN, 0);
    expect(map, WRITE_OUT, 0);
    if (write(fds[0], "x", 1) != -1 || errno != EBADF) errx(1, "expected read-only FD");
    expect(map, WRITE_IN, 1);
    expect(map, WRITE_OUT, 1);

    // Requested read size and actual return differ. Successful writes pass
    // the entry filter but not the -EBADF return filter.
    short_read(fds);
    expect(map, READ_IN, 1);
    expect(map, READ_OUT, 1);
    expect(map, WRITE_IN, 2);
    expect(map, WRITE_OUT, 1);
    close(read_in);
    close(write_in);
    short_read(fds);
    expect(map, READ_IN, 1);
    expect(map, READ_OUT, 2);
    expect(map, WRITE_IN, 2);
    close(read_out);
    close(write_out);
    short_read(fds);
    expect(map, READ_OUT, 2);
    close(fds[0]);
    close(fds[1]);
    puts("wasm_fentry/fexit: vfs_read requested 7 and returned 1, vfs_write matched only VFS -EBADF");
}

static void check_process(int map)
{
    // Let the parent install both TID filters before the child calls exec.
    int gate[2];
    if (pipe(gate) < 0) err(1, "pipe");
    pid_t child = fork();
    if (child < 0) err(1, "fork");
    if (!child) {
        char byte;
        close(gate[1]);
        if (read(gate[0], &byte, 1) != 1) _exit(126);
        close(gate[0]);
        execl("/bin/true", "true", (char *)NULL);
        _exit(127);
    }
    close(gate[0]);
    int exec_link = watch(map, EXEC, 1, child, child); // old_pid
    int exit_link = watch(map, EXIT, 1, 1, child);     // group_dead
    if (write(gate[1], "x", 1) != 1) err(1, "release child");
    close(gate[1]);
    int status;
    if (waitpid(child, &status, 0) < 0) err(1, "waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status)) errx(1, "child failed: %d", status);
    close(exec_link);
    close(exit_link);
    expect(map, EXEC, 1);
    expect(map, EXIT, 1);
    puts("raw_tp/sched_process_exec + sched_process_exit: matched child old_pid and group_dead");
}

static void check_listen(int map)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) err(1, "socket");
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) err(1, "bind");
    int link = watch(map, LISTEN, 2, TCP_LISTEN, gettid());
    if (listen(fd, 1) < 0) err(1, "listen");
    expect(map, LISTEN, 1);

    // tcp_v4_connect is called through the socket's protocol table.
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) < 0) err(1, "getsockname");
    int enter = watch(map, CONNECT_IN, 2, sizeof(addr), gettid());
    int leave = watch(map, CONNECT_OUT, 3, 0, gettid());
    for (int i = 0; i < 2; i++) {
        int client = socket(AF_INET, SOCK_STREAM, 0);
        if (client < 0) err(1, "socket");
        if (connect(client, (struct sockaddr *)&addr, len) < 0) err(1, "connect");
        int peer = accept(fd, NULL, NULL);
        if (peer < 0) err(1, "accept");
        close(peer);
        close(client);
        expect(map, CONNECT_IN, 1);
        expect(map, CONNECT_OUT, 1);
        if (i == 0) {
            close(enter);
            close(leave);
        }
    }
    close(fd);
    close(link);
    expect(map, LISTEN, 1);
    puts("raw_tp/inet_sock_set_state: matched TCP_LISTEN on loopback");
    puts("wasm_fentry/fexit: tcp_v4_connect matched addr_len and return 0 until detach");
}

static void check_block(int map)
{
    // Use a direct read of the guest's read-only Alpine disk even on warm caches.
    _Alignas(4096) static char buf[4096];
    int fd = open("/dev/wda", O_RDONLY | O_DIRECT);
    if (fd < 0) err(1, "open /dev/wda");
    int link = watch(map, BLOCK, 2, sizeof(buf), 0);
    if (pread(fd, buf, sizeof(buf), 0) != sizeof(buf)) err(1, "direct read");
    if (close(link) < 0) err(1, "close block_rq_complete");
    uint64_t n = sample(map, BLOCK);
    if (!n) errx(1, "no successful 4 KiB block completions");
    if (pread(fd, buf, sizeof(buf), 0) != sizeof(buf)) err(1, "second direct read");
    expect(map, BLOCK, n);
    close(fd);
    puts("raw_tp/block_rq_complete: observed successful 4 KiB direct I/O, detached");
}

int check_raw_tp(int counter)
{
    expect_load_rejected(BPF_PROG_TYPE_RAW_TRACEPOINT, BPF_F_SLEEPABLE);
    expect_load_rejected(BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE, 0);
    expect_load_rejected(BPF_PROG_TYPE_TRACEPOINT, BPF_F_SLEEPABLE);
    expect_load_rejected(BPF_PROG_TYPE_PERF_EVENT, 0);
    puts("BPF_PROG_LOAD: rejected sleepable raw_tp and tracepoint, writable raw_tp and perf_event");

    union bpf_attr attr = {
        .map_type = BPF_MAP_TYPE_ARRAY,
        .key_size = sizeof(uint32_t),
        .value_size = sizeof(uint64_t),
        .max_entries = EVENT_COUNT,
    };
    int map = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (map < 0) err(1, "create raw tracepoint counters");
    check_bounds(map);
    check_syscalls(counter, map);
    check_vfs(map);
    check_process(map);
    check_listen(map);
    check_block(map);
    close(map);
    return 0;
}

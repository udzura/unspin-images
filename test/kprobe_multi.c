// Exercise the guest kprobe.multi UAPI without libbpf or kernel addresses.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

enum slot { NO_COOKIE, WRITE_IN, READ_IN, CONNECT_IN, WRITE_OUT, READ_OUT, CONNECT_OUT, SLOTS };
static const char *const symbols[] = { "vfs_write", "vfs_read", "tcp_v4_connect" };
static const uint64_t cookies[SLOTS] = {
    0, 0xabcd000000000001, 0x1234000000000002, 0x5678000000000003,
    0x9876000000000004, 0x4321000000000005, 0xfedc000000000006,
};

struct sample {
    uint64_t hits, cookie, reg;
};

static void reject(int result, int error, const char *what)
{
    if (result >= 0) errx(1, "kprobe.multi accepted %s", what);
    if (errno != error) err(1, "kprobe.multi %s: expected errno %d", what, error);
}

static void check_bad_loads(void)
{
    struct bpf_insn program[] = {
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    union bpf_attr attr = {
        .prog_type = BPF_PROG_TYPE_KPROBE, .license = (uintptr_t)"GPL",
        .insn_cnt = sizeof(program) / sizeof(program[0]), .insns = (uintptr_t)program,
    };
    reject(syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr)), EINVAL, "plain kprobe");
    attr.expected_attach_type = BPF_TRACE_KPROBE_SESSION;
    reject(syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr)), EINVAL, "kprobe session");
    attr.expected_attach_type = BPF_TRACE_KPROBE_MULTI;
    attr.prog_flags = BPF_F_SLEEPABLE;
    reject(syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr)), EINVAL, "sleepable kprobe");
    attr.prog_flags = 0;
    const struct {
        const char *name;
        struct bpf_insn insn;
        int error;
    } cases[] = {
        { "x4", { BPF_LDX | BPF_MEM | BPF_DW, 2, 1, 32, 0 }, EACCES },
        { "unaligned x0", { BPF_LDX | BPF_MEM | BPF_DW, 2, 1, 4, 0 }, EACCES },
        { "32-bit x0", { BPF_LDX | BPF_MEM | BPF_W, 2, 1, 0, 0 }, EACCES },
        { "write x0", { BPF_ST | BPF_MEM | BPF_DW, 1, 0, 0, 0 }, EACCES },
        { "extra helper", { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_smp_processor_id }, EINVAL },
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        program[0] = cases[i].insn;
        reject(syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr)), cases[i].error, cases[i].name);
    }
}

static int load_recorder(int map, unsigned reg)
{
    // The low 32 bits of each cookie select a slot. Preserve all 64 for comparison.
    struct bpf_insn program[] = {
        { BPF_LDX | BPF_MEM | BPF_DW, 6, 1, reg * sizeof(uint64_t), 0 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_attach_cookie },
        { BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_pid_tgid },
        { BPF_JMP32 | BPF_JNE | BPF_K, 0, 0, 11, gettid() },
        { BPF_STX | BPF_MEM | BPF_W, 10, 7, -4, 0 },
        { BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map },
        { 0, 0, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0 },
        { BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem },
        { BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 4, 0 },
        { BPF_STX | BPF_MEM | BPF_DW, 0, 7, offsetof(struct sample, cookie), 0 },
        { BPF_STX | BPF_MEM | BPF_DW, 0, 6, offsetof(struct sample, reg), 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1 },
        { BPF_STX | BPF_ATOMIC | BPF_DW, 0, 1, offsetof(struct sample, hits), BPF_ADD },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    static char log[16384];
    union bpf_attr attr = {
        .prog_type = BPF_PROG_TYPE_KPROBE, .expected_attach_type = BPF_TRACE_KPROBE_MULTI,
        .insn_cnt = sizeof(program) / sizeof(program[0]), .insns = (uintptr_t)program,
        .license = (uintptr_t)"GPL", .log_level = 1, .log_size = sizeof(log), .log_buf = (uintptr_t)log,
    };
    int fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0) err(1, "BPF_PROG_LOAD kprobe.multi x%u (verifier log: %s)", reg, log);
    return fd;
}

static union bpf_attr request(int prog, unsigned count, unsigned flags, const uint64_t *values)
{
    return (union bpf_attr) {
        .link_create = {
            .prog_fd = prog, .attach_type = BPF_TRACE_KPROBE_MULTI,
            .kprobe_multi = {
                .cnt = count, .flags = flags, .syms = (uintptr_t)symbols, .cookies = (uintptr_t)values,
            },
        },
    };
}

static int create_link(union bpf_attr attr)
{
    return syscall(SYS_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
}

static void check_bad_links(int map, int prog)
{
    union bpf_attr attr = request(prog, 1, 0, NULL);
    attr.link_create.attach_type = BPF_PERF_EVENT;
    reject(create_link(attr), EINVAL, "perf event");
    attr.link_create.attach_type = BPF_TRACE_KPROBE_MULTI;
    attr.link_create.target_fd = prog;
    reject(create_link(attr), EINVAL, "target FD");
    attr.link_create.target_fd = 0;
    attr.link_create.flags = 1;
    reject(create_link(attr), EINVAL, "link flags");
    attr.link_create.flags = 0;
    uint64_t addr = 1;
    attr.link_create.kprobe_multi.addrs = (uintptr_t)&addr;
    attr.link_create.kprobe_multi.syms = 0;
    reject(create_link(attr), EINVAL, "address");
    reject(create_link(request(prog, 1, 2, NULL)), EINVAL, "probe flags");
    reject(create_link(request(prog, 0, 0, NULL)), EINVAL, "no symbols");
    const char *names[] = { "vfs_read", "vfs_write", "tcp_v4_connect", "vfs_read" };
    attr = request(prog, 4, 0, NULL);
    attr.link_create.kprobe_multi.syms = (uintptr_t)names;
    reject(create_link(attr), E2BIG, "too many symbols");
    attr.link_create.kprobe_multi.cnt = 2;
    names[1] = "vfs_read";
    reject(create_link(attr), EINVAL, "duplicate symbol");
    names[1] = "vfs_*";
    reject(create_link(attr), ENOENT, "wildcard");
    reject(create_link(request(prog, 2, BPF_F_KPROBE_MULTI_RETURN, NULL)), EINVAL, "x2 on return");
    int x3 = load_recorder(map, 3);
    reject(create_link(request(x3, 3, 0, NULL)), EINVAL, "x3 on tcp_v4_connect");
    close(x3);
}

static int attach(union bpf_attr attr)
{
    int link = create_link(attr);
    if (link < 0) err(1, "BPF_LINK_CREATE kprobe.multi");
    uint64_t addrs[3] = {1, 1, 1}, seen[3] = {1, 1, 1};
    const uint64_t *values = (const uint64_t *)(uintptr_t)attr.link_create.kprobe_multi.cookies;
    struct bpf_link_info info = {
        .kprobe_multi = { .count = 3, .addrs = (uintptr_t)addrs, .cookies = (uintptr_t)seen },
    };
    union bpf_attr get = {
        .info = { .bpf_fd = link, .info_len = sizeof(info), .info = (uintptr_t)&info },
    };
    if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &get, sizeof(get)) < 0)
        err(1, "kprobe.multi link info");
    if (info.type != BPF_LINK_TYPE_KPROBE_MULTI ||
        info.kprobe_multi.count != attr.link_create.kprobe_multi.cnt ||
        info.kprobe_multi.flags != attr.link_create.kprobe_multi.flags)
        errx(1, "unexpected kprobe.multi link info");
    for (unsigned i = 0; i < info.kprobe_multi.count; i++)
        if (addrs[i] != 0 || seen[i] != (values ? values[i] : 0))
            errx(1, "unexpected kprobe.multi address or cookie at index %u", i);
    return link;
}

static void expect(int map, uint32_t key, uint64_t hits, uint64_t reg)
{
    struct sample value;
    union bpf_attr attr = {
        .map_fd = map, .key = (uintptr_t)&key, .value = (uintptr_t)&value,
    };
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) < 0)
        err(1, "BPF_MAP_LOOKUP_ELEM kprobe.multi");
    if (value.hits != hits || value.cookie != cookies[key] || value.reg != reg)
        errx(1, "kprobe.multi slot %u: hits=%" PRIu64 " cookie=%#" PRIx64 " reg=%#" PRIx64,
             key, value.hits, value.cookie, value.reg);
}

static void loopback(void)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof(addr);
    int server = socket(AF_INET, SOCK_STREAM, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0 || client < 0) err(1, "socket");
    if (bind(server, (struct sockaddr *)&addr, len) < 0) err(1, "bind");
    if (listen(server, 1) < 0) err(1, "listen");
    if (getsockname(server, (struct sockaddr *)&addr, &len) < 0) err(1, "getsockname");
    if (connect(client, (struct sockaddr *)&addr, len) < 0) err(1, "connect");
    close(client);
    close(server);
}

static void short_read(int fds[2])
{
    char buf[7];
    if (write(fds[1], "x", 1) != 1 || read(fds[0], buf, sizeof(buf)) != 1)
        err(1, "short pipe read");
}

int check_kprobe_multi(void)
{
    check_bad_loads();
    union bpf_attr attr = {
        .map_type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(uint32_t),
        .value_size = sizeof(struct sample), .max_entries = SLOTS,
    };
    int map = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (map < 0) err(1, "create kprobe.multi map");
    int fds[2];
    if (pipe(fds) < 0) err(1, "pipe");
    int entry = load_recorder(map, 2);
    int ret = load_recorder(map, 0);
    check_bad_links(map, entry);

    int enter = attach(request(entry, 3, 0, &cookies[WRITE_IN]));
    int leave = attach(request(ret, 3, BPF_F_KPROBE_MULTI_RETURN, &cookies[WRITE_OUT]));
    int extra = attach(request(entry, 1, 0, NULL));
    close(entry);
    close(ret);
    int copy = dup(enter);
    if (copy < 0) err(1, "dup kprobe.multi");
    close(enter);
    union bpf_attr detach = { .link_detach = { .link_fd = copy } };
    reject(syscall(SYS_bpf, BPF_LINK_DETACH, &detach, sizeof(detach)), EOPNOTSUPP, "explicit detach");

    short_read(fds);
    loopback();
    expect(map, WRITE_IN, 1, 1);
    expect(map, WRITE_OUT, 1, 1);
    expect(map, READ_IN, 1, 7);
    expect(map, READ_OUT, 1, 1);
    expect(map, CONNECT_IN, 1, sizeof(struct sockaddr_in));
    expect(map, CONNECT_OUT, 1, 0);
    expect(map, NO_COOKIE, 1, 1);

    // Only the last close removes the entry probes. The other links stay live.
    close(copy);
    if (write(fds[0], "xx", 2) != -1 || errno != EBADF) errx(1, "expected read-only FD");
    expect(map, WRITE_IN, 1, 1);
    expect(map, WRITE_OUT, 2, -EBADF);
    expect(map, NO_COOKIE, 2, 2);
    close(extra);
    close(leave);
    short_read(fds);
    expect(map, READ_IN, 1, 7);
    expect(map, READ_OUT, 1, 1);
    expect(map, WRITE_OUT, 2, -EBADF);
    expect(map, NO_COOKIE, 2, 2);
    close(fds[0]);
    close(fds[1]);
    close(map);
    puts("kprobe.multi: matched 64-bit cookies, arguments and signed returns until detach");
    return 0;
}

// Run an IPv4 connect hook only in a private child cgroup, on guest loopback.
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int load_filter(int counter, uint16_t port)
{
    // user_ip4 and user_port are in network byte order. Allow other destinations.
    // Use the UAPI instruction format directly so the guest needs no BTF or ELF loader.
    struct bpf_insn program[] = {
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 1 },
        { BPF_LDX | BPF_MEM | BPF_W, 2, 1, offsetof(struct bpf_sock_addr, user_ip4), 0 },
        { BPF_JMP | BPF_JNE | BPF_K, 2, 0, 2, htonl(INADDR_LOOPBACK) },
        { BPF_LDX | BPF_MEM | BPF_W, 2, 1, offsetof(struct bpf_sock_addr, user_port), 0 },
        { BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1, port },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },

        // Look up counter[0]. A map fd load takes two instruction slots.
        { BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0 },
        { BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, counter },
        { 0, 0, 0, 0, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0 },
        { BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4 },
        { BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem },
        // Count the rejected connect, then return 0 (deny).
        { BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0 },
        { BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1 },
        { BPF_STX | BPF_ATOMIC | BPF_DW, 0, 1, 0, BPF_ADD },
        { BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0 },
        { BPF_JMP | BPF_EXIT, 0, 0, 0, 0 },
    };
    static char log[16384];
    union bpf_attr attr = {
        .prog_type = BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        .expected_attach_type = BPF_CGROUP_INET4_CONNECT,
        .insn_cnt = sizeof(program) / sizeof(program[0]),
        .insns = (uintptr_t)program,
        .license = (uintptr_t)"GPL",
        .log_level = 1,
        .log_size = sizeof(log),
        .log_buf = (uintptr_t)log,
    };
    int fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0) err(1, "BPF_PROG_LOAD (verifier log: %s)", log);
    puts("BPF_PROG_LOAD: cgroup/connect4");
    return fd;
}

static int listener(struct sockaddr_in *addr)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) err(1, "socket");
    *addr = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (bind(fd, (struct sockaddr *)addr, sizeof(*addr)) < 0) err(1, "bind");
    if (listen(fd, 4) < 0) err(1, "listen");
    socklen_t len = sizeof(*addr);
    if (getsockname(fd, (struct sockaddr *)addr, &len) < 0) err(1, "getsockname");
    return fd;
}

static void try_connect(const char *phase, const struct sockaddr_in *addr, int blocked)
{
    // Use a fresh socket each time so the hook is run for every attempt.
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) err(1, "socket");
    int result = connect(fd, (const struct sockaddr *)addr, sizeof(*addr));
    if (result < 0 && (!blocked || errno != EPERM)) err(1, "%s: connect", phase);
    if (result == 0 && blocked) errx(1, "%s: connect unexpectedly succeeded", phase);
    printf("%s: 127.0.0.1:%u %s\n", phase, ntohs(addr->sin_port), blocked ? "EPERM" : "connected");
    close(fd);
}

static void run_probe(const char *dir, int counter)
{
    int group = open(dir, O_DIRECTORY | O_RDONLY);
    if (group < 0) err(1, "open cgroup");
    int procs = openat(group, "cgroup.procs", O_WRONLY);
    if (procs < 0 || write(procs, "0", 1) != 1) err(1, "join cgroup");
    close(procs);

    struct sockaddr_in target, control;
    int target_fd = listener(&target);
    int control_fd = listener(&control);
    try_connect("before attach", &target, 0);
    int prog = load_filter(counter, target.sin_port);
    union bpf_attr attach = {
        .link_create = {
            .prog_fd = prog, .target_fd = group, .attach_type = BPF_CGROUP_INET4_CONNECT,
        },
    };
    int link = syscall(SYS_bpf, BPF_LINK_CREATE, &attach, sizeof(attach));
    if (link < 0) err(1, "BPF_LINK_CREATE");
    close(prog);
    try_connect("attached", &target, 1);
    try_connect("control", &control, 0);
    union bpf_attr detach = { .link_detach = { .link_fd = link } };
    if (syscall(SYS_bpf, BPF_LINK_DETACH, &detach, sizeof(detach)) < 0) err(1, "BPF_LINK_DETACH");
    close(link);
    try_connect("after detach", &target, 0);
    close(control_fd);
    close(target_fd);
    close(group);
}

int check_connect4(int counter)
{
    char dir[] = "/sys/fs/cgroup/unspin-XXXXXX";
    if (!mkdtemp(dir)) err(1, "create child cgroup");
    pid_t child = fork();
    if (child == 0) {
        alarm(30);
        run_probe(dir, counter);
        exit(0);
    }
    int status;
    if (child < 0) {
        warn("fork");
    } else {
        pid_t done;
        do {
            done = waitpid(child, &status, 0);
        } while (done < 0 && errno == EINTR);
        if (done < 0) err(1, "waitpid");
        if (WIFSIGNALED(status)) warnx("probe killed by signal %d", WTERMSIG(status));
    }
    if (rmdir(dir) < 0) err(1, "remove child cgroup");
    return child < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

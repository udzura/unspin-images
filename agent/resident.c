// The guest only accepts connections from the host on an ephemeral vsock
// port. Spinel owns sampling and JSON. Keep the Linux socket ABI here.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

static int listener;
static int client;
static char hello[36] = "USA1";
static struct stat passwd_file, group_file;

static int transfer(int fd, void *data, size_t n, int sending)
{
    char *p = data;
    while (n) {
        ssize_t len = sending ? send(fd, p, n, MSG_NOSIGNAL) : read(fd, p, n);
        if (len < 0 && errno == EINTR) continue;
        if (len <= 0) return -1;
        p += len;
        n -= len;
    }
    return 0;
}

static int frame(int fd, char tag, const char *data, uint32_t length)
{
    // The guest and wire format are little endian.
    char header[5] = {tag};
    memcpy(header + 1, &length, 4);
    if (transfer(fd, header, sizeof header, 1)) return -1;
    return transfer(fd, (void *)data, length, 1);
}

static int unchanged(const char *path, const struct stat *saved)
{
    struct stat now;
    return !stat(path, &now) && now.st_dev == saved->st_dev &&
        now.st_ino == saved->st_ino && now.st_ctim.tv_sec == saved->st_ctim.tv_sec &&
        now.st_ctim.tv_nsec == saved->st_ctim.tv_nsec;
}

int agent_start(void)
{
    struct sockaddr_vm addr = {
        .svm_family = AF_VSOCK, .svm_port = VMADDR_PORT_ANY, .svm_cid = VMADDR_CID_ANY
    };
    socklen_t size = sizeof addr;
    if (!getuid() || !geteuid() || transfer(0, hello + 4, 32, 0) ||
        stat("/etc/passwd", &passwd_file) || stat("/etc/group", &group_file)) return -1;

    listener = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, size) ||
        getsockname(listener, (struct sockaddr *)&addr, &size) || listen(listener, 64)) return -1;

    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid) {
        dprintf(1, "%u\n", addr.svm_port);
        _exit(0);
    }
    if (setsid() < 0) _exit(1);
    for (int i = 0; i < 3; i++) if (dup2(null, i) < 0) _exit(1);
    close(null);
    return 0;
}

// Run commands directly from the resident user session. All pipes and
// sockets are CLOEXEC. A single poll loop services independent children,
// including commands inherited by a fork without their original clients.
#define MAX_JOBS 64
#define MAX_ARGS 65535
#define MAX_INPUT 4096
struct job {
    pid_t pid;
    int client, out[2], pidfd;
    int64_t deadline;
    int hung_up;
};

static struct job jobs[MAX_JOBS];
static int active;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void fail(int fd, const char *reason)
{
    frame(fd, '!', reason, strlen(reason));
    close(fd);
}

static void launch(int fd)
{
    uint32_t sizes[2];
    if (transfer(fd, sizes, sizeof sizes, 0) || sizes[0] < 2 ||
        sizes[0] > MAX_ARGS || sizes[1] > MAX_INPUT || active == MAX_JOBS)
        return fail(fd, "invalid or busy agent request");

    char *data = malloc(sizes[0] + sizes[1]);
    if (!data || transfer(fd, data, sizes[0] + sizes[1], 0) ||
        !*data || data[sizes[0] - 1]) {
        free(data);
        return fail(fd, "invalid agent arguments");
    }
    size_t argc = 0;
    for (size_t i = 0; i < sizes[0]; i++) if (!data[i]) argc++;
    char **argv = calloc(argc + 1, sizeof *argv);
    if (!argv) {
        free(data);
        return fail(fd, "cannot allocate arguments");
    }
    for (size_t i = 0, pos = 0; i < argc; i++) {
        argv[i] = data + pos;
        pos += strlen(argv[i]) + 1;
    }

    int pipes[3][2] = {{-1, -1}, {-1, -1}, {-1, -1}};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_init(&actions);
    posix_spawnattr_init(&attr);
    int err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
    for (int i = 0; !err && i < 3; i++) {
        if (pipe2(pipes[i], O_CLOEXEC)) err = errno;
        else err = posix_spawn_file_actions_adddup2(&actions, pipes[i][i != 0], i);
    }
    // At most PIPE_BUF bytes, so stdin can be filled before spawning.
    if (!err && sizes[1] && write(pipes[0][1], data + sizes[0], sizes[1]) != sizes[1])
        err = EIO;
    pid_t pid;
    // A provisioner may have replaced the home since the last command.
    const char *home = getenv("HOME");
    if ((!home || chdir(home)) && chdir("/")) err = errno;
    if (!err) err = posix_spawnp(&pid, argv[0], &actions, &attr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (err) {
        char msg[512];
        snprintf(msg, sizeof msg, "exec %s: %s", argv[0], strerror(err));
        fail(fd, msg);
    } else {
        struct job *j = &jobs[active++];
        *j = (struct job){.pid = pid, .client = fd, .out = {pipes[1][0], pipes[2][0]},
                          .pidfd = syscall(SYS_pidfd_open, pid, 0), .deadline = now_ms() + 180000};
        pipes[1][0] = pipes[2][0] = -1;
        for (int i = 0; i < 2; i++) fcntl(j->out[i], F_SETFL, O_NONBLOCK);
    }
    for (int i = 0; i < 3; i++)
        for (int k = 0; k < 2; k++)
            if (pipes[i][k] >= 0) close(pipes[i][k]);
    free(argv);
    free(data);
}

static void drain(struct job *j, int index, size_t budget)
{
    int fd = j->out[index];
    char buf[16384];
    while (fd >= 0 && budget) {
        ssize_t n = read(fd, buf, budget < sizeof buf ? budget : sizeof buf);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
        if (n <= 0) {
            close(fd);
            j->out[index] = -1;
            break;
        }
        // On restore the caller belongs to the original VM. Keep draining
        // the branch's pipes so its child can still make progress.
        if (j->client >= 0 && frame(j->client, index ? 'R' : 'O', buf, n)) {
            close(j->client);
            j->client = -1;
        }
        budget -= n;
    }
}

static void finish(struct job *j, int status)
{
    // The child exited. Drain queued bytes without waiting for descendants
    // that inherited stdout or stderr.
    for (int i = 0; i < 2; i++) {
        drain(j, i, 1024 * 1024);
        if (j->out[i] >= 0) close(j->out[i]);
    }
    if (j->pidfd >= 0) close(j->pidfd);
    if (j->client >= 0) {
        char result[2] = {WIFSIGNALED(status) ? 1 : 0,
                          WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status)};
        frame(j->client, 'X', result, sizeof result);
        close(j->client);
    }
    *j = jobs[--active];
}

// Sleep indefinitely while idle. A pidfd also wakes us for a silent command
// that closes its pipes early. Older guests can fall back to waitpid.
static int ready(int server)
{
    for (;;) {
        struct pollfd fds[1 + 3 * MAX_JOBS] = {{server, POLLIN, 0}};
        int timeout = -1;
        int64_t now = now_ms();
        for (int i = 0; i < active; i++) {
            struct job *j = &jobs[i];
            int ms = j->deadline > now ? j->deadline - now : 0;
            if (j->pidfd < 0 && ms > 10) ms = 10;
            if (timeout < 0 || ms < timeout) timeout = ms;
            fds[1 + 3*i] = (struct pollfd){j->out[0], POLLIN, 0};
            fds[2 + 3*i] = (struct pollfd){j->out[1], POLLIN, 0};
            fds[3 + 3*i] = (struct pollfd){j->pidfd, POLLIN, 0};
        }
        if (server < 0 && !active) return -1;
        if (poll(fds, 1 + 3 * active, timeout) < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        now = now_ms();
        for (int i = active - 1; i >= 0; i--) {
            struct job *j = &jobs[i];
            for (int k = 0; k < 2; k++)
                if (fds[1 + 3*i + k].revents) drain(j, k, 65536);
            int status;
            if (waitpid(j->pid, &status, WNOHANG) == j->pid) finish(j, status);
            else if (now >= j->deadline) {
                kill(-j->pid, j->hung_up ? SIGKILL : SIGHUP);
                j->hung_up = 1;
                j->deadline = now + 1000;
            }
        }
        if (fds[0].revents & POLLIN) return 0;
        if (fds[0].revents) return -1;
    }
}

int agent_next(void)
{
    for (;;) {
        if (ready(listener)) return -1;
        struct sockaddr_vm peer;
        socklen_t size = sizeof peer;
        client = accept4(listener, (struct sockaddr *)&peer, &size, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            return -1;
        }
        // Never retain credentials across a change to the account database.
        if (!unchanged("/etc/passwd", &passwd_file) ||
            !unchanged("/etc/group", &group_file)) {
            close(client);
            close(listener);
            return ready(-1);
        }
        struct timeval limit = {.tv_sec = 5};
        char op;
        if (peer.svm_cid == VMADDR_CID_HOST &&
            !setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit) &&
            !setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit) &&
            !transfer(client, hello, sizeof hello, 1) && !transfer(client, &op, 1, 0)) {
            if (op == 'S') return 1;
            if (op == 'P') return 2;
            if (op == 'E') {
                launch(client);
                continue;
            }
        }
        close(client);
    }
}

void agent_reply(const char *json)
{
    frame(client, 'J', json, strlen(json));
    close(client);
}

// The guest only accepts connections from the host on an ephemeral vsock
// port. Spinel owns sampling and JSON. Keep the Linux socket ABI here.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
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

int agent_next(void)
{
    for (;;) {
        struct sockaddr_vm peer;
        socklen_t size = sizeof peer;
        client = accept4(listener, (struct sockaddr *)&peer, &size, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            return -1;
        }
        // Never retain credentials across a change to the account database.
        if (!unchanged("/etc/passwd", &passwd_file) ||
            !unchanged("/etc/group", &group_file)) return -1;
        struct timeval limit = {.tv_sec = 5};
        char op;
        if (peer.svm_cid == VMADDR_CID_HOST &&
            !setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit) &&
            !setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit) &&
            !transfer(client, hello, sizeof hello, 1) && !transfer(client, &op, 1, 0)) {
            if (op == 'S') return 1;
            if (op == 'P') return 2;
        }
        close(client);
    }
}

void agent_reply(const char *json)
{
    frame(client, 'J', json, strlen(json));
    close(client);
}

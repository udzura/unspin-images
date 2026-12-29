// Linux socket ABI for the Spinel network subcommand. One poll loop,
// one bounded buffer per direction. No DNS parsing or upstream selection.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

enum { DNS = 1053, TCP = 1054, LISTENERS = 258, CLIENTS = 24, MAX_DNS = 4096 };
static struct sockaddr_in endpoints[LISTENERS];
static int listeners[LISTENERS], count, control;
static struct sockaddr_un ctl = { .sun_family = AF_UNIX };

struct buffer {
    unsigned char data[16384];
    size_t offset, end;
};
struct client {
    int local, host, connecting, eof;
    struct sockaddr_in peer;
    time_t expires;
    struct buffer up, down;
};
static struct client clients[CLIENTS];

static int bind_local(const char *ip, int port, int type)
{
    if (count == LISTENERS) return -1;
    struct sockaddr_in *addr = &endpoints[count];
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr->sin_addr) != 1) return -1;
    int fd = socket(AF_INET, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    int one = 1;
    if (fd < 0 || (type == SOCK_STREAM &&
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one)) ||
        bind(fd, (struct sockaddr *)addr, sizeof *addr) ||
        (type == SOCK_STREAM && listen(fd, 32))) return -1;
    listeners[count++] = fd;
    return 0;
}

int net_dns(void)
{
    if (geteuid() || bind_local("127.0.0.53", 53, SOCK_DGRAM)) return -1;
    return bind_local("127.0.0.53", 53, SOCK_STREAM);
}

int net_forward(const char *ip, int port)
{
    struct in_addr addr;
    if (inet_pton(AF_INET, ip, &addr) != 1 || ntohl(addr.s_addr) < 0x0a000220 ||
        ntohl(addr.s_addr) > 0x0a0002fe || port < 1 || port > 65535) return -1;
    return bind_local(ip, port, SOCK_STREAM);
}

// The controller creates a fresh root-only directory for each launch.
// Stop is acknowledged only after all listeners and streams are closed.
static int control_socket(const char *path)
{
    if (geteuid() || *path != '/' || strlen(path) >= sizeof ctl.sun_path) return -1;
    strcpy(ctl.sun_path, path);
    return socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
}

int net_stop(const char *path)
{
    int fd = control_socket(path);
    char ack;
    if (fd < 0 || connect(fd, (struct sockaddr *)&ctl, sizeof ctl)) return -1;
    return read(fd, &ack, 1) == 1 && ack == 'K' ? 0 : -1;
}

int net_start(const char *path)
{
    umask(077);
    control = control_socket(path);
    if (control < 0 || bind(control, (struct sockaddr *)&ctl, sizeof ctl) ||
        listen(control, 1)) return -1;
    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0) return -1;
    int ready[2];
    if (pipe2(ready, O_CLOEXEC)) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid) {
        close(ready[1]);
        char ack;
        _exit(read(ready[0], &ack, 1) == 1 && ack == 'K' ? 0 : 1);
    }
    close(ready[0]);
    if (setsid() < 0) _exit(1);
    for (int i = 0; i < 3; ++i) if (dup2(null, i) < 0) _exit(1);
    close(null);
    for (int i = 0; i < CLIENTS; ++i) clients[i].host = -1;
    if (write(ready[1], "K", 1) != 1) _exit(1);
    close(ready[1]);
    return 0;
}

static void release(struct client *c)
{
    if (c->local >= 0) close(c->local);
    if (c->host >= 0) close(c->host);
    c->host = -1;
}

static void incoming(struct client *c, int i)
{
    c->up.offset = c->up.end = c->down.offset = c->down.end = 0;
    c->eof = 0;
    c->local = -1;
    if (!i) {
        // Give datagrams the same two-octet length prefix as DNS over TCP.
        socklen_t len = sizeof c->peer;
        ssize_t n = recvfrom(listeners[0], c->up.data + 2, MAX_DNS, MSG_TRUNC,
                             (struct sockaddr *)&c->peer, &len);
        if (n <= 0 || n > MAX_DNS) return;
        c->up.data[0] = n >> 8;
        c->up.data[1] = n;
        c->up.end = n + 2;
    } else {
        c->local = accept4(listeners[i], NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (c->local < 0) return;
        if (i > 1) {
            // Destination as IPv4 + TCP port, both in network byte order.
            memcpy(c->up.data, &endpoints[i].sin_addr, 4);
            memcpy(c->up.data + 4, &endpoints[i].sin_port, 2);
            c->up.end = 6;
        }
    }
    c->expires = time(NULL) + (i ? 300 : 5);
    struct sockaddr_vm addr = { .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST,
                                .svm_port = i > 1 ? TCP : DNS };
    c->host = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (c->host < 0) { release(c); return; }
    c->connecting = connect(c->host, (struct sockaddr *)&addr, sizeof addr) < 0;
    if (c->connecting && errno != EINPROGRESS) release(c);
}

static int send_buffer(int fd, struct buffer *b)
{
    ssize_t n = send(fd, b->data + b->offset, b->end - b->offset, MSG_NOSIGNAL);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    if (n <= 0) return -1;
    b->offset += n;
    if (b->offset == b->end) b->offset = b->end = 0;
    return 0;
}

static int pump(struct client *c, short local, short host)
{
    if (c->connecting) {
        if (!host) return 0;
        int err;
        socklen_t len = sizeof err;
        if (getsockopt(c->host, SOL_SOCKET, SO_ERROR, &err, &len) || err) return -1;
        c->connecting = 0;
    }
    if ((host & POLLOUT) && c->up.end && send_buffer(c->host, &c->up)) return -1;
    if ((local & POLLOUT) && c->down.end && send_buffer(c->local, &c->down)) return -1;
    if (!c->up.end && !c->eof && (local & (POLLIN | POLLHUP | POLLERR))) {
        ssize_t n = read(c->local, c->up.data, sizeof c->up.data);
        if (n < 0) return errno == EAGAIN || errno == EINTR ? 0 : -1;
        if (!n) {
            c->eof = 1;
            shutdown(c->host, SHUT_WR);
        }
        c->up.end = n;
    }
    if ((c->local < 0 || !c->down.end) && (host & (POLLIN | POLLHUP | POLLERR))) {
        size_t at = c->down.end;
        ssize_t n = read(c->host, c->down.data + at, sizeof c->down.data - at);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
        if (n <= 0) return -1;
        c->down.end += n;
        if (c->local < 0 && c->down.end >= 2) {
            size_t size = c->down.data[0] * 256u + c->down.data[1];
            if (size > MAX_DNS) return -1;
            if (c->down.end >= size + 2) {
                sendto(listeners[0], c->down.data + 2, size, 0,
                       (struct sockaddr *)&c->peer, sizeof c->peer);
                return -1;
            }
        }
    }
    if (c->local >= 0 && (host || local)) c->expires = time(NULL) + 300;
    return 0;
}

int net_step(void)
{
    struct pollfd p[1 + LISTENERS + 2 * CLIENTS];
    p[0] = (struct pollfd){control, POLLIN, 0};
    // Reserve four slots for resolving names during concurrent downloads.
    int base = 1 + count, free_slot = -1, available = 0;
    for (int j = 0; j < CLIENTS; ++j) {
        struct client *c = &clients[j];
        int used = c->host >= 0;
        if (!used) { free_slot = j; ++available; }
        int l = !c->up.end && !c->eof ? POLLIN : 0;
        if (c->down.end) l |= POLLOUT;
        int h = !c->down.end || c->local < 0 ? POLLIN : 0;
        if (c->connecting || c->up.end) h |= POLLOUT;
        p[base + 2*j] = (struct pollfd){used && l ? c->local : -1, l, 0};
        p[base + 2*j + 1] = (struct pollfd){h ? c->host : -1, h, 0};
    }
    for (int i = 0; i < count; ++i)
        p[1+i] = (struct pollfd){available > (i > 1 ? 4 : 0) ? listeners[i] : -1, POLLIN, 0};
    int rc = poll(p, base + CLIENTS * 2, available == CLIENTS ? -1 : 1000);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    if (p[0].revents) {
        int stop = accept(control, NULL, NULL);
        close(control);
        unlink(ctl.sun_path);
        for (int i = 0; i < count; ++i) close(listeners[i]);
        for (int j = 0; j < CLIENTS; ++j) if (clients[j].host >= 0) release(&clients[j]);
        send(stop, "K", 1, MSG_NOSIGNAL);
        close(stop);
        return 1;
    }
    time_t now = time(NULL);
    for (int j = 0; j < CLIENTS; ++j) {
        struct client *c = &clients[j];
        if (c->host >= 0 && (now >= c->expires ||
            pump(c, p[base + 2*j].revents, p[base + 2*j + 1].revents))) release(c);
    }
    if (free_slot >= 0) {
        for (int i = 0; i < count; ++i) if (p[1+i].revents) {
            incoming(&clients[free_slot], i);
            break;
        }
    }
    return 0;
}

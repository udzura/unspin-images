// Trace the main thread of one command. Keep its stdout and exit status intact.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <err.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "trace.h"

static const unsigned char bpf_elf[] = {
#embed "vfs-trace.bpf.o"
};

static void print_data(const struct io_event *e)
{
    if (e->data_len < 0) {
        fputs(" data=<fault>", stderr);
        return;
    }
    if (!e->data_len)
        return;
    fputs(" data=\"", stderr);
    for (int i = 0; i < e->data_len; i++) {
        unsigned char c = e->data[i];
        if (c >= 32 && c <= 126 && c != '"' && c != '\\')
            fputc(c, stderr);
        else
            fprintf(stderr, "\\x%02x", c);
    }
    fputs(e->result > e->data_len ? "\"..." : "\"", stderr);
}

static int print_event(void *ctx, void *data, size_t size)
{
    const struct io_event *e = data;
    if (size != sizeof(*e) || e->data_len > PREVIEW_BYTES ||
        (e->op != VFS_READ && e->op != VFS_WRITE))
        return -EINVAL;
    fprintf(stderr, "vfs-trace tid=%u op=%s pos=", (unsigned)e->pid_tgid,
            e->op == VFS_READ ? "read" : "write");
    if (e->pos_status)
        fputs(e->pos_status > 0 ? "-" : "<fault>", stderr);
    else
        fprintf(stderr, "%lld", e->pos);
    fprintf(stderr, " requested=%llu result=%lld duration_ns=%llu",
            e->count, e->result, e->duration_ns);
    print_data(e);
    fputc('\n', stderr);
    (*(unsigned long *)ctx)++;
    return 0;
}

static struct bpf_link *attach(struct bpf_object *obj, bool ret)
{
    const char *syms[] = { "vfs_read", "vfs_write" };
    const __u64 cookies[] = { VFS_READ, VFS_WRITE };
    LIBBPF_OPTS(bpf_kprobe_multi_opts, opts,
                .syms = syms, .cookies = cookies, .cnt = 2, .retprobe = ret);
    const char *name = ret ? "io_return" : "io_enter";
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, name);
    if (!prog) errx(1, "missing %s", name);
    struct bpf_link *link = bpf_program__attach_kprobe_multi_opts(prog, NULL, &opts);
    if (!link) err(1, "attach %s", name);
    return link;
}

int main(int argc, char **argv)
{
    bool preview = argc > 1 && !strcmp(argv[1], "--preview");
    int sep = preview ? 2 : 1;
    if (argc <= sep + 1 || strcmp(argv[sep], "--")) {
        fputs("usage: vfs-trace [--preview] -- COMMAND [ARG ...]\n", stderr);
        return 2;
    }
    struct bpf_object *obj = bpf_object__open_mem(bpf_elf, sizeof(bpf_elf), NULL);
    if (!obj || bpf_object__load(obj)) err(1, "load VFS probes");
    int state = bpf_object__find_map_fd_by_name(obj, "state");
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    if (state < 0 || events < 0) errx(1, "missing VFS map");
    unsigned long received = 0;
    struct ring_buffer *rb = ring_buffer__new(events, print_event, &received, NULL);
    if (!rb) err(1, "ring_buffer__new");
    struct bpf_link *exit_link = attach(obj, true);
    struct bpf_link *entry_link = attach(obj, false);

    __u32 key = 0;
    struct trace_state s = { .preview = preview };
    pid_t child = fork();
    if (child < 0) err(1, "fork");
    if (!child) {
        __u32 pid = getpid();
        s.pid_tgid = ((__u64)pid << 32) | pid;
        if (bpf_map_update_elem(state, &key, &s, BPF_ANY)) err(1, "select child");
        char **cmd = argv + sep + 1;
        execvp(cmd[0], cmd);
        err(errno == ENOENT ? 127 : 126, "exec %s", cmd[0]);
    }

    int status;
    for (;;) {
        int n = ring_buffer__poll(rb, 50);
        if (n < 0 && n != -EINTR) errx(1, "ring_buffer__poll: %s", strerror(-n));
        pid_t done = waitpid(child, &status, WNOHANG);
        if (done == child) break;
        if (done < 0 && errno != EINTR) err(1, "waitpid");
    }
    if (bpf_link__destroy(entry_link) || bpf_link__destroy(exit_link))
        err(1, "detach VFS probes");
    // A very short command can exit between poll and waitpid.
    if (ring_buffer__consume(rb) < 0) err(1, "drain events");
    if (bpf_map_lookup_elem(state, &key, &s)) err(1, "read trace state");
    fprintf(stderr, "vfs-trace received=%lu dropped=%u\n", received, s.dropped);
    ring_buffer__free(rb);
    bpf_object__close(obj);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

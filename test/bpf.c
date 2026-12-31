// Guest-side tests for the bpf syscall. No libbpf or bpftool required.
#include <errno.h>
#include <inttypes.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int check_connect4(int counter);
int check_raw_tp(int counter);
int check_kprobe_multi(void);
int check_probe_read(void);
int check_ringbuf(void);

static int create_map(void)
{
    union bpf_attr attr = {
        .map_type = BPF_MAP_TYPE_ARRAY,
        .key_size = sizeof(uint32_t),
        .value_size = sizeof(uint64_t),
        .max_entries = 1,
    };
    return syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
}

static int pin_map(int fd, const char *path)
{
    union bpf_attr attr = { .pathname = (uintptr_t)path, .bpf_fd = fd };
    return syscall(SYS_bpf, BPF_OBJ_PIN, &attr, sizeof(attr));
}

static int open_map(const char *path)
{
    union bpf_attr get = { .pathname = (uintptr_t)path };
    int fd = syscall(SYS_bpf, BPF_OBJ_GET, &get, sizeof(get));
    if (fd < 0) {
        perror("BPF_OBJ_GET");
        return -1;
    }

    // The kernel copies the map's actual value size into the caller's buffer.
    struct bpf_map_info info = {0};
    union bpf_attr attr = {
        .info = { .bpf_fd = fd, .info_len = sizeof(info), .info = (uintptr_t)&info },
    };
    if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) < 0) {
        perror("BPF_OBJ_GET_INFO_BY_FD");
    } else if (info.type == BPF_MAP_TYPE_ARRAY && info.max_entries == 1 &&
               info.key_size == sizeof(uint32_t) && info.value_size == sizeof(uint64_t)) {
        return fd;
    } else {
        fputs("expected a single-entry array map with a 64-bit value\n", stderr);
    }
    close(fd);
    return -1;
}

static int access_value(int fd, const char *input)
{
    uint32_t key = 0;
    uint64_t value = 0;
    union bpf_attr attr = {
        .map_fd = fd, .key = (uintptr_t)&key, .value = (uintptr_t)&value,
    };
    if (input) {
        char *end;
        errno = 0;
        value = strtoull(input, &end, 10);
        if (*input < '0' || *input > '9' || *end || errno == ERANGE) {
            fputs("expected an unsigned 64-bit decimal value\n", stderr);
            return 1;
        }
        if (syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0) {
            perror("BPF_MAP_UPDATE_ELEM");
            return 1;
        }
    } else {
        if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) < 0) {
            perror("BPF_MAP_LOOKUP_ELEM");
            return 1;
        }
        printf("%" PRIu64 "\n", value);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "ringbuf"))
        return check_ringbuf();
    if (argc == 2 && !strcmp(argv[1], "probe-read"))
        return check_probe_read();
    if (argc == 2 && !strcmp(argv[1], "kprobe-multi"))
        return check_kprobe_multi();

    int pin = argc == 3 && !strcmp(argv[1], "pin");
    int read_map = argc == 3 && !strcmp(argv[1], "read");
    int write_map = argc == 4 && !strcmp(argv[1], "write");
    int connect4 = argc == 3 && !strcmp(argv[1], "connect4");
    int raw_tp = argc == 3 && !strcmp(argv[1], "raw-tp");
    if (argc != 1 && !pin && !read_map && !write_map && !connect4 && !raw_tp) {
        fputs("usage: bpf-check [pin PATH | read PATH | write PATH VALUE | connect4 PATH | raw-tp PATH | kprobe-multi | probe-read | ringbuf]\n", stderr);
        return 2;
    }

    int create = argc == 1 || pin;
    int fd = create ? create_map() : open_map(argv[2]);
    if (fd < 0) {
        int err = errno;
        if (create) perror("BPF_MAP_CREATE");
        return create && err == ENOSYS ? 38 : 1;
    }

    int status = 0;
    if (pin) {
        if (pin_map(fd, argv[2]) < 0) {
            perror("BPF_OBJ_PIN");
            status = 1;
        }
    } else if (connect4) {
        status = check_connect4(fd);
    } else if (raw_tp) {
        status = check_raw_tp(fd);
    } else if (!create) {
        status = access_value(fd, write_map ? argv[3] : NULL);
    }
    if (close(fd) < 0) {
        perror("close");
        return 1;
    }
    if (argc == 1) puts("BPF_MAP_CREATE: ok");
    return status;
}

// A minimal availability check. No program is loaded or attached.
#include <errno.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
    union bpf_attr attr = {
        .map_type = BPF_MAP_TYPE_ARRAY,
        .key_size = 4,
        .value_size = 8,
        .max_entries = 1,
    };
    int fd = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (fd < 0) {
        int err = errno;
        perror("BPF_MAP_CREATE");
        return err == ENOSYS ? 38 : 1;
    }
    if (close(fd) < 0) {
        perror("close");
        return 1;
    }
    puts("BPF_MAP_CREATE: ok");
    return 0;
}

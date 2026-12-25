// Exercise EOF, rewind and positional reads on one open /dev/unspin-io.
#include <err.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>

static uint64_t sample(int fd, bool positional)
{
    char report[512];
    uint64_t bytes;
    ssize_t n = positional ? pread(fd, report, sizeof(report) - 1, 0)
                           : read(fd, report, sizeof(report) - 1);
    if (n < 0)
        err(1, "sample");
    report[n] = '\0';
    if (sscanf(report, "read_bytes %*s write_bytes %" SCNu64, &bytes) != 1)
        errx(1, "missing write_bytes in %s", report);
    return bytes;
}

int main(void)
{
    int sink = open("/dev/null", O_WRONLY);
    int fd = open("/dev/unspin-io", O_RDONLY);
    if (sink < 0 || fd < 0)
        err(1, "open");

    // Other guest tasks can add writes. Each interval has a known lower bound.
    const char data[4096] = {0};
    // Read to EOF, rewind once, then take two snapshots with pread.
    uint64_t previous = 0;
    for (int i = 0; i < 4; i++) {
        if (write(sink, data, sizeof(data)) != (ssize_t)sizeof(data))
            errx(1, "failed to generate a write");
        if (i == 1 && lseek(fd, 0, SEEK_SET) != 0)
            err(1, "rewind");
        uint64_t bytes = sample(fd, i >= 2);
        if (bytes < previous + sizeof(data))
            errx(1, "sample %d lost writes (%" PRIu64 " -> %" PRIu64 ")", i, previous, bytes);
        previous = bytes;
        char extra;
        if (i < 2 && read(fd, &extra, 1) != 0)
            errx(1, "expected EOF after sample %d", i);
    }
    close(fd);
    close(sink);
    puts("I/O counters accumulate across rewind and pread on the same FD");
    return 0;
}

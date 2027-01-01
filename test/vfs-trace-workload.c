// Deterministic file and pipe I/O for the vfs-trace smoke test.
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    char path[] = "/tmp/vfs-trace-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) err(1, "mkstemp");
    int ro = open(path, O_RDONLY);
    if (unlink(path) || ro < 0) err(1, "open read-only");
    const char sample[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    char buf[16];
    memset(buf, '!', sizeof(buf));
    if (lseek(fd, 7, SEEK_SET) != 7 || write(fd, sample, 36) != 36 ||
        lseek(fd, 40, SEEK_SET) != 40 || read(fd, buf, sizeof(buf)) != 3 ||
        memcmp(buf, "xyz", 3) || read(fd, buf, sizeof(buf)) != 0)
        errx(1, "file I/O");
    if (write(ro, "hidden", 6) != -1 || errno != EBADF)
        errx(1, "expected EBADF");
    close(ro);
    close(fd);

    int fds[2];
    if (pipe(fds) || write(fds[1], "a\0\nb", 4) != 4 || read(fds[0], buf, 16) != 4)
        err(1, "pipe I/O");
    // The tracer must ignore I/O by descendants of the selected command.
    pid_t child = fork();
    if (child < 0) err(1, "fork");
    if (!child) _exit(write(fds[1], "excluded", 8) == 8 ? 0 : 1);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status))
        errx(1, "descendant I/O");
    close(fds[0]);
    close(fds[1]);
    return 23;
}

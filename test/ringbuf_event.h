#ifndef RINGBUF_EVENT_H
#define RINGBUF_EVENT_H

#include <linux/types.h>

struct syscall_event {
    __u64 pid_tgid;
    __u64 nr;
};

#endif

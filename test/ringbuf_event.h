#ifndef RINGBUF_EVENT_H
#define RINGBUF_EVENT_H

#include <linux/types.h>

struct syscall_event {
    __u64 pid_tgid;
    __u64 nr;
};

struct sequence_event {
    __u64 pid_tgid;
    __u64 seq;
};

struct ring_stats {
    __u64 size, available, consumer, producer, overwrite;
    __u32 sent, discarded, reserve_failed;
    __s32 output_result;
};

#endif

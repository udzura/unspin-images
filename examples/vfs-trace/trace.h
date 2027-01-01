#ifndef VFS_TRACE_H
#define VFS_TRACE_H

#include <linux/types.h>

enum { VFS_READ = 1, VFS_WRITE = 2 };
enum { PREVIEW_BYTES = 32 };

// Only the main thread of one command is traced. The entry and return
// probes share this slot. A user buffer address never goes to the ring.
struct trace_state {
    __u64 pid_tgid;
    __u32 preview, dropped;
    __u32 depth, op;
    __u64 start_ns, count, buf;
    __s64 pos;
    __s32 pos_status;
};

struct io_event {
    __u64 pid_tgid, duration_ns, count;
    __s64 pos, result;
    __u32 op;
    __s32 pos_status;  // 0 = valid, 1 = no position, negative = probe fault
    __s32 data_len;    // negative on probe fault
    unsigned char data[PREVIEW_BYTES];
};

#endif

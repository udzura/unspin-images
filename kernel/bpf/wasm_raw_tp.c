// SPDX-License-Identifier: GPL-2.0
/* Read-only raw tracepoints using the regular BPF raw link lifetime. */
#include <linux/args.h>
#include <linux/blk-mq.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/trace_events.h>
#include <net/tcp.h>
#include <trace/events/block.h>
#include <trace/events/sched.h>
#include <trace/events/sock.h>
#include <trace/events/syscalls.h>

static const struct bpf_func_proto *
raw_tp_func_proto(enum bpf_func_id id, const struct bpf_prog *prog)
{
	switch (id) {
	case BPF_FUNC_map_lookup_elem:
	case BPF_FUNC_map_update_elem:
	case BPF_FUNC_map_delete_elem:
	case BPF_FUNC_get_current_pid_tgid:
	case BPF_FUNC_get_current_uid_gid:
	case BPF_FUNC_ktime_get_ns:
		return bpf_base_func_proto(id, prog);
	default:
		return NULL;
	}
}

static bool raw_tp_valid_access(int off, int size, enum bpf_access_type type,
				const struct bpf_prog *prog,
				struct bpf_insn_access_aux *info)
{
	return bpf_tracing_ctx_access(off, size, type);
}

const struct bpf_verifier_ops raw_tracepoint_verifier_ops = {
	.get_func_proto = raw_tp_func_proto,
	.is_valid_access = raw_tp_valid_access,
};

const struct bpf_prog_ops raw_tracepoint_prog_ops = {
	.test_run = bpf_prog_test_run_raw_tp,
};

/* As in __bpf_trace_run(), protect map access and prevent recursion. */
static void run_raw_tp(struct bpf_raw_tp_link *link, u64 *args)
{
	struct bpf_prog *prog = link->link.prog;
	struct bpf_trace_run_ctx ctx = { .bpf_cookie = link->cookie };
	struct bpf_run_ctx *old;

	rcu_read_lock_dont_migrate();
	if (unlikely(!bpf_prog_get_recursion_context(prog))) {
		bpf_prog_inc_misses_counter(prog);
		goto out;
	}
	old = bpf_set_run_ctx(&ctx.run_ctx);
	bpf_prog_run(prog, args);
	bpf_reset_run_ctx(old);
out:
	bpf_prog_put_recursion_context(prog);
	rcu_read_unlock_migrate();
}

/*
 * Name, Linux callback prototype, then one u64 value per raw argument.
 * Preserve the bits of narrow integers (see include/trace/bpf_probe.h).
 */
#define WASM_RAW_TRACEPOINTS(X) \
	X(sys_enter, TP_PROTO(struct pt_regs *regs, long id), \
	  (unsigned long)regs, id) \
	X(sys_exit, TP_PROTO(struct pt_regs *regs, long ret), \
	  (unsigned long)regs, ret) \
	X(sched_process_exec, TP_PROTO(struct task_struct *p, pid_t old_pid, \
				       struct linux_binprm *bprm), \
	  (unsigned long)p, (u32)old_pid, (unsigned long)bprm) \
	X(sched_process_exit, TP_PROTO(struct task_struct *p, bool group_dead), \
	  (unsigned long)p, group_dead) \
	X(inet_sock_set_state, TP_PROTO(const struct sock *sk, int oldstate, int newstate), \
	  (unsigned long)sk, (u32)oldstate, (u32)newstate) \
	X(block_rq_complete, TP_PROTO(struct request *rq, blk_status_t error, unsigned int bytes), \
	  (unsigned long)rq, (__force u8)error, bytes)

#define DEFINE_PROBE(name, proto, ...)					\
static void on_##name(void *data, proto)				\
{									\
	u64 args[] = { __VA_ARGS__ };					\
									\
	static_assert(COUNT_ARGS(proto) == ARRAY_SIZE(args));		\
	static_assert(ARRAY_SIZE(args) <= MAX_BPF_FUNC_ARGS);		\
	check_trace_callback_type_##name(on_##name);			\
	run_raw_tp(data, args);						\
}

WASM_RAW_TRACEPOINTS(DEFINE_PROBE)

#define PROBE_ENTRY(name, proto, ...)					\
	{ .tp = &__tracepoint_##name, .bpf_func = on_##name,		\
	  .num_args = COUNT_ARGS(__VA_ARGS__) },

/*
 * The bundler swaps each exported wrapper with its target after wasm-opt.
 * Only the wrapper's direct call is redirected to the original body. Existing
 * callers (including table entries) keep the target's function index.
 *
 * Target, return type, prototype, call arguments, then one raw slot per arg.
 * Exit probes append the signed return value after the original arguments.
 */
#define WASM_FUNCTIONS(X) \
	X(vfs_read, ssize_t, \
	  TP_PROTO(struct file *file, char __user *buf, size_t count, loff_t *pos), \
	  TP_ARGS(file, buf, count, pos), \
	  (unsigned long)file, (unsigned long)buf, count, (unsigned long)pos) \
	X(vfs_write, ssize_t, \
	  TP_PROTO(struct file *file, const char __user *buf, size_t count, loff_t *pos), \
	  TP_ARGS(file, buf, count, pos), \
	  (unsigned long)file, (unsigned long)buf, count, (unsigned long)pos) \
	X(tcp_v4_connect, int, \
	  TP_PROTO(struct sock *sk, struct sockaddr_unsized *addr, int len), \
	  TP_ARGS(sk, addr, len), (unsigned long)sk, (unsigned long)addr, (u32)len)

static void on_function(void *data, u64 *slots)
{
	run_raw_tp(data, slots);
}

#define FUNCTION_TRACE(event)						\
	DECLARE_TRACE_EVENT(event, TP_PROTO(u64 *slots), TP_ARGS(slots)); \
	DEFINE_TRACE(event, TP_PROTO(u64 *slots), TP_ARGS(slots));

#define FUNCTION_WRAPPER(fn, result, proto, params, ...)		\
FUNCTION_TRACE(wasm_fentry_##fn)					\
FUNCTION_TRACE(wasm_fexit_##fn)						\
typeof(fn) unspin_wrap_##fn;						\
__attribute__((export_name("unspin_wrap_" #fn)))			\
result unspin_wrap_##fn(proto)						\
{									\
	result ret;							\
									\
	static_assert(COUNT_ARGS(proto) == COUNT_ARGS(__VA_ARGS__));	\
	static_assert(COUNT_ARGS(proto) + 1 <= MAX_BPF_FUNC_ARGS);	\
	if (trace_wasm_fentry_##fn##_enabled()) {			\
		u64 entry[] = { __VA_ARGS__ };				\
		trace_wasm_fentry_##fn(entry);				\
	}								\
	ret = fn(params);						\
	if (trace_wasm_fexit_##fn##_enabled()) {				\
		u64 exit[] = { __VA_ARGS__, ret };			\
		trace_wasm_fexit_##fn(exit);				\
	}								\
	return ret;							\
}

WASM_FUNCTIONS(FUNCTION_WRAPPER)

#define FUNCTION_ENTRY(fn, result, proto, params, ...)			\
	{ .tp = &__tracepoint_wasm_fentry_##fn, .bpf_func = on_function, \
	  .num_args = COUNT_ARGS(__VA_ARGS__) },				\
	{ .tp = &__tracepoint_wasm_fexit_##fn, .bpf_func = on_function, \
	  .num_args = COUNT_ARGS(__VA_ARGS__) + 1 },

static struct bpf_raw_event_map raw_events[] = {
	WASM_RAW_TRACEPOINTS(PROBE_ENTRY)
	WASM_FUNCTIONS(FUNCTION_ENTRY)
};

struct bpf_raw_event_map *bpf_get_raw_tracepoint(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(raw_events); i++)
		if (!strcmp(name, raw_events[i].tp->name))
			return &raw_events[i];
	return NULL;
}

int bpf_probe_register(struct bpf_raw_event_map *btp, struct bpf_raw_tp_link *link)
{
	struct bpf_prog_aux *aux = link->link.prog->aux;

	/* The verifier only learns the concrete tracepoint at attach time. */
	if (aux->max_ctx_offset > btp->num_args * sizeof(u64) || aux->max_tp_access)
		return -EINVAL;
	return tracepoint_probe_register_may_exist(btp->tp, btp->bpf_func, link);
}

int bpf_probe_unregister(struct bpf_raw_event_map *btp, struct bpf_raw_tp_link *link)
{
	return tracepoint_probe_unregister(btp->tp, btp->bpf_func, link);
}

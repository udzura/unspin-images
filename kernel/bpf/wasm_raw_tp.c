// SPDX-License-Identifier: GPL-2.0
/* Read-only BPF probes on static Wasm kernel tracepoints. */
#include <linux/args.h>
#include <linux/blk-mq.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/security.h>
#include <linux/trace_events.h>
#include <linux/uaccess.h>
#include <net/tcp.h>
#include <trace/events/block.h>
#include <trace/events/sched.h>
#include <trace/events/sock.h>
#include <trace/events/syscalls.h>

#ifdef CONFIG_WASM_BPF_PROBE_READ
/*
 * User pointers belong to the current task's software page tables.
 * A short copy can leave a prefix in dst, which the verifier treats as
 * fully initialized even when the helper returns an error.
 */
BPF_CALL_3(wasm_probe_read_user, void *, dst, u32, size, const void __user *, src)
{
	int ret = copy_from_user_nofault(dst, src, size);

	if (unlikely(ret < 0))
		memset(dst, 0, size);
	return ret;
}

BPF_CALL_3(wasm_probe_read_kernel, void *, dst, u32, size, u64, addr)
{
	int ret = -EFAULT;

	/*
	 * Wasm's __get_kernel_nofault is a plain linear-memory load. Check
	 * the full 64-bit range before lowering to a Wasm memory index.
	 * Subtract only after checking the upper bound to avoid wraparound.
	 */
	if (!size)
		return 0;
	if (addr >= memory_start && addr < memory_end && size <= memory_end - addr)
		ret = copy_from_kernel_nofault(dst, (const void *)addr, size);
	if (unlikely(ret < 0))
		memset(dst, 0, size);
	return ret;
}

static const struct bpf_func_proto wasm_probe_read_user_proto = {
	.func = wasm_probe_read_user,
	.gpl_only = true,
	.ret_type = RET_INTEGER,
	.arg1_type = ARG_PTR_TO_UNINIT_MEM,
	.arg2_type = ARG_MEM_SIZE_OR_ZERO,
	.arg3_type = ARG_ANYTHING,
};

static const struct bpf_func_proto wasm_probe_read_kernel_proto = {
	.func = wasm_probe_read_kernel,
	.gpl_only = true,
	.ret_type = RET_INTEGER,
	.arg1_type = ARG_PTR_TO_UNINIT_MEM,
	.arg2_type = ARG_MEM_SIZE_OR_ZERO,
	.arg3_type = ARG_ANYTHING,
};
#endif

static const struct bpf_func_proto *
raw_tp_func_proto(enum bpf_func_id id, const struct bpf_prog *prog)
{
	switch (id) {
#ifdef CONFIG_WASM_BPF_PROBE_READ
	case BPF_FUNC_probe_read_user:
	case BPF_FUNC_probe_read_kernel:
		/* Match bpf_base_func_proto() without publishing global helpers. */
		if (!bpf_token_capable(prog->aux->token, CAP_BPF) ||
		    !bpf_token_capable(prog->aux->token, CAP_PERFMON))
			return NULL;
		if (id == BPF_FUNC_probe_read_user)
			return &wasm_probe_read_user_proto;
		return security_locked_down(LOCKDOWN_BPF_READ_KERNEL) < 0 ?
		       NULL : &wasm_probe_read_kernel_proto;
#endif
#ifdef CONFIG_WASM_BPF_RINGBUF
	case BPF_FUNC_ringbuf_output:
	case BPF_FUNC_ringbuf_reserve:
	case BPF_FUNC_ringbuf_submit:
	case BPF_FUNC_ringbuf_discard:
	case BPF_FUNC_ringbuf_query:
#endif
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

#ifdef CONFIG_WASM_BPF_TRACEPOINT_LOAD
/*
 * libbpf checks for split probe-read helpers by loading a tracepoint
 * program. Use the same helper policy as the probes that will run it.
 * Leave is_valid_access and test_run unset: there is no event context.
 */
static const struct bpf_func_proto *
tracepoint_load_func_proto(enum bpf_func_id id, const struct bpf_prog *prog)
{
	if (id == BPF_FUNC_probe_read_kernel || id == BPF_FUNC_probe_read_user)
		return raw_tp_func_proto(id, prog);
	return NULL;
}

const struct bpf_verifier_ops tracepoint_verifier_ops = {
	.get_func_proto = tracepoint_load_func_proto,
};

const struct bpf_prog_ops tracepoint_prog_ops = {};
#endif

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
static void run_probe(struct bpf_prog *prog, u64 cookie, u64 *args)
{
	struct bpf_trace_run_ctx ctx = { .bpf_cookie = cookie };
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

static void run_raw_tp(struct bpf_raw_tp_link *link, u64 *args)
{
	run_probe(link->link.prog, link->cookie, args);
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

#ifdef CONFIG_WASM_BPF_KPROBE_MULTI
/* The wrappers already supply consecutive u64 slots at the offsets of arm64
 * x0..x3. Return probes start at the final slot (x0 = signed result).
 * Verify the common upper bound here and the actual arity at link time.
 */
static bool multi_valid_access(int off, int size, enum bpf_access_type type,
			       const struct bpf_prog *prog,
			       struct bpf_insn_access_aux *info)
{
	static_assert(offsetof(struct user_pt_regs, regs[0]) == 0);
	return type == BPF_READ && size == sizeof(u64) && off >= 0 &&
	       off % size == 0 && off < offsetof(struct user_pt_regs, regs[4]);
}

BPF_CALL_1(wasm_attach_cookie, void *, ctx)
{
	return container_of(current->bpf_ctx, struct bpf_trace_run_ctx, run_ctx)->bpf_cookie;
}

static const struct bpf_func_proto cookie_proto = {
	.func = wasm_attach_cookie,
	.ret_type = RET_INTEGER,
	.arg1_type = ARG_PTR_TO_CTX,
};

static const struct bpf_func_proto *
multi_func_proto(enum bpf_func_id id, const struct bpf_prog *prog)
{
	if (id == BPF_FUNC_get_attach_cookie)
		return &cookie_proto;
	return raw_tp_func_proto(id, prog);
}

const struct bpf_verifier_ops kprobe_verifier_ops = {
	.get_func_proto = multi_func_proto,
	.is_valid_access = multi_valid_access,
};

const struct bpf_prog_ops kprobe_prog_ops = {};

#define MULTI_TARGET(fn, result, proto, params, ...) \
	{ #fn, &__tracepoint_wasm_fentry_##fn, &__tracepoint_wasm_fexit_##fn, \
	  COUNT_ARGS(__VA_ARGS__) },

static const struct multi_target {
	const char *name;
	struct tracepoint *entry;
	struct tracepoint *exit;
	u32 nargs;
} multi_targets[] = {
	WASM_FUNCTIONS(MULTI_TARGET)
};

struct multi_probe {
	struct wasm_multi_link *owner;
	struct tracepoint *tp;
	u32 first;
	u64 cookie;
};

struct wasm_multi_link {
	struct bpf_link link;
	bool active;
	u32 count;
	struct multi_probe probes[ARRAY_SIZE(multi_targets)];
};

static void on_multi(void *data, u64 *slots)
{
	struct multi_probe *probe = data;

	if (smp_load_acquire(&probe->owner->active))
		run_probe(probe->owner->link.prog, probe->cookie, slots + probe->first);
}

static void multi_release(struct bpf_link *link)
{
	struct wasm_multi_link *multi = container_of(link, struct wasm_multi_link, link);

	WRITE_ONCE(multi->active, false);
	for (u32 i = 0; i < multi->count; i++) {
		struct multi_probe *probe = &multi->probes[i];

		tracepoint_probe_unregister(probe->tp, on_multi, probe);
	}
}

static void multi_free(struct bpf_link *link)
{
	kfree(container_of(link, struct wasm_multi_link, link));
}

static int multi_info(const struct bpf_link *link, struct bpf_link_info *info)
{
	const struct wasm_multi_link *multi = container_of(link, struct wasm_multi_link, link);
	u64 __user *cookies = u64_to_user_ptr(info->kprobe_multi.cookies);
	u64 __user *addrs = u64_to_user_ptr(info->kprobe_multi.addrs);
	u32 count = info->kprobe_multi.count;

	if (!!count != !!addrs || (cookies && !count))
		return -EINVAL;
	info->kprobe_multi.count = multi->count;
	info->kprobe_multi.flags = link->flags;
	info->kprobe_multi.missed = 0;
	if (!addrs)
		return 0;
	/* Wasm function indices are not kernel addresses. */
	for (u32 i = 0; i < min(count, multi->count); i++)
		if (put_user(0, &addrs[i]) ||
		    (cookies && put_user(multi->probes[i].cookie, &cookies[i])))
			return -EFAULT;
	return count < multi->count ? -ENOSPC : 0;
}

static const struct bpf_link_ops multi_ops = {
	.release = multi_release,
	.dealloc_deferred = multi_free,
	.fill_link_info = multi_info,
};

static int multi_resolve(struct wasm_multi_link *multi, const union bpf_attr *attr)
{
	const typeof(attr->link_create.kprobe_multi) *opts = &attr->link_create.kprobe_multi;
	const char __user * const __user *syms = u64_to_user_ptr(opts->syms);
	const u64 __user *cookies = u64_to_user_ptr(opts->cookies);
	bool ret = opts->flags & BPF_F_KPROBE_MULTI_RETURN;

	for (u32 i = 0; i < opts->cnt; i++) {
		struct multi_probe *probe = &multi->probes[i];
		const char __user *sym;
		char name[KSYM_NAME_LEN];
		long len;

		if (get_user(sym, &syms[i]) ||
		    (cookies && get_user(probe->cookie, &cookies[i])))
			return -EFAULT;
		len = strncpy_from_user(name, sym, sizeof(name));
		if (len < 0)
			return len;
		if (len == sizeof(name))
			return -ENAMETOOLONG;

		for (size_t j = 0; j < ARRAY_SIZE(multi_targets); j++) {
			const struct multi_target *target = &multi_targets[j];
			u32 nregs = ret ? 1 : target->nargs;

			if (strcmp(name, target->name))
				continue;
			if (multi->link.prog->aux->max_ctx_offset > nregs * sizeof(u64))
				return -EINVAL;
			probe->owner = multi;
			probe->tp = ret ? target->exit : target->entry;
			probe->first = ret ? target->nargs : 0;
			break;
		}
		if (!probe->tp)
			return -ENOENT;
		for (u32 j = 0; j < i; j++)
			if (multi->probes[j].tp == probe->tp)
				return -EINVAL;
	}
	return 0;
}

int bpf_kprobe_multi_link_attach(const union bpf_attr *attr, struct bpf_prog *prog)
{
	const typeof(attr->link_create.kprobe_multi) *opts = &attr->link_create.kprobe_multi;
	struct bpf_link_primer primer;
	struct wasm_multi_link *multi;
	int err;

	if (attr->link_create.flags || attr->link_create.target_fd ||
	    attr->link_create.attach_type != BPF_TRACE_KPROBE_MULTI ||
	    prog->expected_attach_type != BPF_TRACE_KPROBE_MULTI || prog->sleepable ||
	    !opts->syms || opts->addrs || !opts->cnt ||
	    (opts->flags & ~BPF_F_KPROBE_MULTI_RETURN))
		return -EINVAL;
	if (opts->cnt > ARRAY_SIZE(multi_targets))
		return -E2BIG;

	multi = kzalloc_obj(*multi);
	if (!multi)
		return -ENOMEM;
	bpf_link_init(&multi->link, BPF_LINK_TYPE_KPROBE_MULTI, &multi_ops,
		      prog, BPF_TRACE_KPROBE_MULTI);
	multi->link.flags = opts->flags;
	err = multi_resolve(multi, attr);
	if (err)
		goto free;
	err = bpf_link_prime(&multi->link, &primer);
	if (err)
		goto free;

	/* Publish only a complete set. Cleanup skips release on an unsettled link. */
	for (u32 i = 0; i < opts->cnt; i++) {
		struct multi_probe *probe = &multi->probes[i];

		err = tracepoint_probe_register_may_exist(probe->tp, on_multi, probe);
		if (err) {
			multi_release(&multi->link);
			tracepoint_synchronize_unregister();
			bpf_link_cleanup(&primer);
			return err;
		}
		multi->count++;
	}
	smp_store_release(&multi->active, true);
	return bpf_link_settle(&primer);
free:
	kfree(multi);
	return err;
}
#endif

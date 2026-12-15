#include "event.h"
#include "policy.h"

#define SEC(name) __attribute__((section(name), used))

struct ringbuf_map {
    unsigned int type;
    unsigned int max_entries;
};
struct ringbuf_map events SEC(".maps") = {27, 256 * 1024};

struct sys_enter_ctx {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    long id;
    unsigned long args[6];
};

static void *(*bpf_ringbuf_reserve)(void *map, unsigned long long size,
                                    unsigned long long flags) = (void *)131;
static long (*bpf_ringbuf_submit)(void *data, unsigned long long flags) =
    (void *)132;
static void (*bpf_ringbuf_discard)(void *data, unsigned long long flags) =
    (void *)133;
static unsigned long long (*bpf_ktime_get_ns)(void) = (void *)5;
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static unsigned long long (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_probe_read_user_str)(void *dst, unsigned int size,
                                       const void *src) = (void *)114;
static long (*bpf_probe_read_user)(void *dst, unsigned int size,
                                   const void *src) = (void *)112;

SEC("tracepoint/raw_syscalls/sys_enter")
int guard_sys_enter(struct sys_enter_ctx *ctx)
{
    long nr = ctx->id;
    if (!guard_is_watched(nr))
        return 0;

    struct guard_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns = bpf_ktime_get_ns();
    unsigned long long pid_tgid = bpf_get_current_pid_tgid();
    unsigned long long uid_gid = bpf_get_current_uid_gid();
    e->pid = pid_tgid >> 32;
    e->tid = (unsigned int)pid_tgid;
    e->uid = (unsigned int)uid_gid;
    e->gid = uid_gid >> 32;
    e->syscall_nr = nr;
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    const void *path = 0;
    if (nr == SYS_EXECVE || nr == SYS_MOUNT)
        path = (const void *)ctx->args[0];
    else if (nr == SYS_EXECVEAT || nr == SYS_OPENAT)
        path = (const void *)ctx->args[1];

    if (path)
        bpf_probe_read_user_str(e->path, sizeof(e->path), path);

    if (nr == SYS_CONNECT) {
        const char *sa = (const char *)ctx->args[1];
        unsigned short family = 0;
        unsigned short port_be = 0;
        bpf_probe_read_user(&family, sizeof(family), sa);
        bpf_probe_read_user(&port_be, sizeof(port_be), sa + 2);
        e->family = family;
        e->port = (port_be >> 8) | (port_be << 8);
        if (family == 2) /* AF_INET */
            bpf_probe_read_user(e->addr, 4, sa + 4);
        else if (family == 10) /* AF_INET6 */
            bpf_probe_read_user(e->addr, 16, sa + 8);
    }

    if (nr == SYS_OPENAT && !guard_is_sensitive_path(e->path)) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";

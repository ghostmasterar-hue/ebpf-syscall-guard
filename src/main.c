#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "alert.h"
#include "event.h"
#include "policy.h"
#include "guard_bpf.h"

#define RING_SIZE (256 * 1024)
static volatile sig_atomic_t stop;

static void on_signal(int sig) { (void)sig; stop = 1; }

static int bpf_syscall(enum bpf_cmd cmd, union bpf_attr *attr)
{
    return syscall(SYS_bpf, cmd, attr, sizeof(*attr));
}

static const char *syscall_name(long nr)
{
    switch (nr) {
    case SYS_EXECVE: return "execve";
    case SYS_EXECVEAT: return "execveat";
    case SYS_PTRACE: return "ptrace";
    case SYS_OPENAT: return "openat";
    case SYS_CONNECT: return "connect";
    case SYS_MOUNT: return "mount";
    case SYS_INIT_MODULE: return "init_module";
    case SYS_FINIT_MODULE: return "finit_module";
    case SYS_BPF: return "bpf";
    default: return "unknown";
    }
}

static void print_json_string(const char *s, size_t max)
{
    putchar('"');
    for (size_t i = 0; i < max && s[i]; i++) {
        unsigned char c = s[i];
        if (c == '"' || c == '\\')
            printf("\\%c", c);
        else if (c >= 32 && c < 127)
            putchar(c);
        else
            printf("\\u%04x", c);
    }
    putchar('"');
}

static void print_event(const struct guard_event *e)
{
    printf("{\"ts_ns\":%llu,\"pid\":%u,\"tid\":%u,\"uid\":%u,\"gid\":%u,"
           "\"syscall\":%ld,\"name\":\"%s\",\"comm\":",
           e->ts_ns, e->pid, e->tid, e->uid, e->gid,
           e->syscall_nr, syscall_name(e->syscall_nr));
    print_json_string(e->comm, sizeof(e->comm));
    printf(",\"path\":");
    print_json_string(e->path, sizeof(e->path));
    if (e->syscall_nr == SYS_CONNECT) {
        char ip[INET6_ADDRSTRLEN] = "";
        if (e->family == AF_INET || e->family == AF_INET6)
            inet_ntop(e->family, e->addr, ip, sizeof(ip));
        printf(",\"family\":%u,\"ip\":\"%s\",\"port\":%u",
               e->family, ip, e->port);
    }
    printf("}\n");
    fflush(stdout);
}

static void print_alert(const struct guard_event *e, const char *path)
{
    printf("{\"alert\":\"sensitive_then_connect\",\"pid\":%u,\"comm\":",
           e->pid);
    print_json_string(e->comm, sizeof(e->comm));
    printf(",\"path\":");
    print_json_string(path, 128);
    printf("}\n");
    fflush(stdout);
}

static bool event_matches(const struct guard_event *e, unsigned int pid,
                          long uid, const char *comm)
{
    if (pid && e->pid != pid)
        return false;
    if (uid >= 0 && e->uid != (unsigned int)uid)
        return false;
    if (comm && strncmp(e->comm, comm, sizeof(e->comm)))
        return false;
    return true;
}

static int self_test(void)
{
    if (!guard_is_watched(SYS_EXECVE) || !guard_is_watched(SYS_PTRACE) || !guard_is_watched(SYS_CONNECT) ||
        !guard_is_watched(SYS_MOUNT) || !guard_is_watched(SYS_BPF) ||
        guard_is_watched(0))
        return 1;
    if (!guard_is_sensitive_path("/etc/shadow") ||
        !guard_is_sensitive_path("/root/.ssh/id_ed25519") ||
        guard_is_sensitive_path("/etc/passwd") ||
        guard_is_sensitive_path("/tmp/shadow"))
        return 1;
    struct alert_state states[ALERT_SLOTS] = {0};
    struct guard_event open_event = {.ts_ns = 1000, .pid = 7,
                                     .syscall_nr = SYS_OPENAT};
    struct guard_event connect_event = {.ts_ns = 2000, .pid = 7,
                                        .syscall_nr = SYS_CONNECT};
    char alert_path[128];
    strcpy(open_event.path, "/etc/shadow");
    if (alert_observe(states, &open_event, alert_path, sizeof(alert_path)) ||
        !alert_observe(states, &connect_event, alert_path,
                       sizeof(alert_path)) ||
        strcmp(alert_path, "/etc/shadow"))
        return 1;
    struct guard_event filter_event = {.pid = 7, .uid = 1000};
    strcpy(filter_event.comm, "curl");
    if (!event_matches(&filter_event, 7, 1000, "curl") ||
        event_matches(&filter_event, 8, -1, NULL) ||
        event_matches(&filter_event, 0, 0, NULL) ||
        event_matches(&filter_event, 0, -1, "wget"))
        return 1;
    char ip[INET6_ADDRSTRLEN];
    unsigned char addr4[4] = {127, 0, 0, 1};
    if (!inet_ntop(AF_INET, addr4, ip, sizeof(ip)) ||
        strcmp(ip, "127.0.0.1"))
        return 1;
    if (sizeof(guard_bpf_insns) % 8 != 0 || sizeof(guard_bpf_insns) == 0)
        return 1;
    printf("self-test ok: %zu BPF instructions embedded\n",
           sizeof(guard_bpf_insns) / 8);
    return 0;
}

int main(int argc, char **argv)
{
    int duration = 0;
    unsigned int only_pid = 0;
    long only_uid = -1;
    const char *only_comm = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--self-test"))
            return self_test();
        if (!strcmp(argv[i], "--duration") && i + 1 < argc)
            duration = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--pid") && i + 1 < argc)
            only_pid = strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--uid") && i + 1 < argc)
            only_uid = strtol(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--comm") && i + 1 < argc)
            only_comm = argv[++i];
        else {
            fprintf(stderr, "usage: %s [--duration SECONDS] [--pid PID] [--uid UID] [--comm NAME]\n",
                    argv[0]);
            return 2;
        }
    }

    union bpf_attr map_attr = {0};
    map_attr.map_type = BPF_MAP_TYPE_RINGBUF;
    map_attr.max_entries = RING_SIZE;
    int map_fd = bpf_syscall(BPF_MAP_CREATE, &map_attr);
    if (map_fd < 0) {
        perror("create ring buffer (need CAP_BPF or root)");
        return 1;
    }

    struct bpf_insn *insns = malloc(sizeof(guard_bpf_insns));
    memcpy(insns, guard_bpf_insns, sizeof(guard_bpf_insns));
    for (size_t i = 0; i < sizeof(guard_bpf_map_patches) /
                                sizeof(guard_bpf_map_patches[0]); i++) {
        insns[guard_bpf_map_patches[i]].src_reg = BPF_PSEUDO_MAP_FD;
        insns[guard_bpf_map_patches[i]].imm = map_fd;
    }

    char log[16384] = {0};
    union bpf_attr prog_attr = {0};
    prog_attr.prog_type = BPF_PROG_TYPE_TRACEPOINT;
    prog_attr.insns = (uint64_t)insns;
    prog_attr.insn_cnt = sizeof(guard_bpf_insns) / sizeof(struct bpf_insn);
    prog_attr.license = (uint64_t)"GPL";
    prog_attr.log_buf = (uint64_t)log;
    prog_attr.log_size = sizeof(log);
    prog_attr.log_level = 1;
    int prog_fd = bpf_syscall(BPF_PROG_LOAD, &prog_attr);
    if (prog_fd < 0) {
        fprintf(stderr, "load BPF program: %s\n%s\n", strerror(errno), log);
        return 1;
    }

    FILE *id_file = fopen(
        "/sys/kernel/tracing/events/raw_syscalls/sys_enter/id", "r");
    if (!id_file)
        id_file = fopen(
            "/sys/kernel/debug/tracing/events/raw_syscalls/sys_enter/id", "r");
    if (!id_file) {
        perror("open tracepoint id");
        return 1;
    }
    int tp_id = -1;
    if (fscanf(id_file, "%d", &tp_id) != 1) {
        fprintf(stderr, "could not read tracepoint id\n");
        return 1;
    }
    fclose(id_file);

    struct perf_event_attr pe = {0};
    pe.type = PERF_TYPE_TRACEPOINT;
    pe.size = sizeof(pe);
    pe.config = tp_id;
    pe.sample_period = 1;
    pe.wakeup_events = 1;

    /* A perf tracepoint is per-CPU, so attach once on every online CPU. */
    long cpu_count = sysconf(_SC_NPROCESSORS_CONF);
    if (cpu_count < 1)
        cpu_count = 1;
    int *perf_fds = calloc((size_t)cpu_count, sizeof(*perf_fds));
    if (!perf_fds) {
        perror("calloc perf fds");
        return 1;
    }
    for (long cpu = 0; cpu < cpu_count; cpu++)
        perf_fds[cpu] = -1;
    long attached = 0;
    for (long cpu = 0; cpu < cpu_count; cpu++) {
        perf_fds[cpu] = syscall(SYS_perf_event_open, &pe, -1, cpu, -1,
                                PERF_FLAG_FD_CLOEXEC);
        if (perf_fds[cpu] < 0 && errno == ENODEV)
            continue; /* CPU is offline or not present. */
        if (perf_fds[cpu] < 0 ||
            ioctl(perf_fds[cpu], PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 ||
            ioctl(perf_fds[cpu], PERF_EVENT_IOC_ENABLE, 0) < 0) {
            fprintf(stderr, "attach BPF program on CPU %ld: %s\n",
                    cpu, strerror(errno));
            for (long i = 0; i < cpu_count; i++)
                if (perf_fds[i] >= 0)
                    close(perf_fds[i]);
            free(perf_fds);
            return 1;
        }
        attached++;
    }
    if (attached == 0) {
        fprintf(stderr, "no online CPU found\n");
        free(perf_fds);
        return 1;
    }

    long page = sysconf(_SC_PAGESIZE);
    size_t map_size = page + 2 * RING_SIZE;
    char *ring = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                      MAP_SHARED, map_fd, 0);
    if (ring == MAP_FAILED) {
        perror("mmap ring buffer");
        return 1;
    }
    volatile unsigned long long *consumer =
        (volatile unsigned long long *)ring;
    volatile unsigned long long *producer =
        (volatile unsigned long long *)(ring + page);
    char *data = ring + page;
    unsigned long long pos = *consumer;

    struct alert_state alert_states[ALERT_SLOTS] = {0};
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    fprintf(stderr, "watching exec, ptrace, sensitive opens, connect, mount, modules, bpf\n");

    while (!stop) {
        if (duration > 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec - start.tv_sec >= duration)
                break;
        }
        unsigned long long prod = *producer;
        if (pos == prod) {
            struct pollfd pfd = {.fd = map_fd, .events = POLLIN};
            poll(&pfd, 1, 200);
            continue;
        }
        char *rec = data + (pos & (RING_SIZE - 1));
        unsigned int len;
        memcpy(&len, rec, sizeof(len));
        bool busy = len & (1u << 31);
        bool discard = len & (1u << 30);
        len &= (1u << 30) - 1;
        if (busy) {
            struct timespec ts = {.tv_nsec = 100000};
            nanosleep(&ts, NULL);
            continue;
        }
        if (!discard && len >= sizeof(struct guard_event)) {
            struct guard_event e;
            /* Records never wrap: the kernel pads to the ring start. */
            memcpy(&e, rec + 8, sizeof(e));
            if (event_matches(&e, only_pid, only_uid, only_comm)) {
                char alert_path[128];
                print_event(&e);
                if (alert_observe(alert_states, &e, alert_path,
                                  sizeof(alert_path)))
                    print_alert(&e, alert_path);
            }
        }
        pos += (len + 8 + 7) & ~7ull;
        *consumer = pos;
    }

    for (long cpu = 0; cpu < cpu_count; cpu++) {
        if (perf_fds[cpu] < 0)
            continue;
        ioctl(perf_fds[cpu], PERF_EVENT_IOC_DISABLE, 0);
        close(perf_fds[cpu]);
    }
    free(perf_fds);
    munmap(ring, map_size);
    close(prog_fd);
    close(map_fd);
    free(insns);
    return 0;
}

#ifndef ALERT_H
#define ALERT_H

#include <string.h>
#include "event.h"
#include "policy.h"

#define ALERT_WINDOW_NS (10ull * 1000 * 1000 * 1000)
#define ALERT_SLOTS 128

struct alert_state {
    unsigned int pid;
    unsigned long long sensitive_ns;
    char path[128];
};

static int alert_observe(struct alert_state *states,
                         const struct guard_event *e,
                         char *alert_path, size_t alert_path_size)
{
    struct alert_state *slot = &states[e->pid % ALERT_SLOTS];
    if (slot->pid != e->pid) {
        slot->pid = e->pid;
        slot->sensitive_ns = 0;
        slot->path[0] = 0;
    }
    if (e->syscall_nr == SYS_OPENAT) {
        slot->sensitive_ns = e->ts_ns;
        strncpy(slot->path, e->path, sizeof(slot->path) - 1);
        slot->path[sizeof(slot->path) - 1] = 0;
        return 0;
    }
    if (e->syscall_nr == SYS_CONNECT && slot->sensitive_ns &&
        e->ts_ns >= slot->sensitive_ns &&
        e->ts_ns - slot->sensitive_ns <= ALERT_WINDOW_NS) {
        strncpy(alert_path, slot->path, alert_path_size - 1);
        alert_path[alert_path_size - 1] = 0;
        slot->sensitive_ns = 0;
        return 1;
    }
    return 0;
}

#endif

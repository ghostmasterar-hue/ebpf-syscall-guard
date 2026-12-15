#ifndef POLICY_H
#define POLICY_H

/* x86_64 syscall numbers. */
#define SYS_CONNECT 42
#define SYS_EXECVE 59
#define SYS_MOUNT 165
#define SYS_INIT_MODULE 175
#define SYS_FINIT_MODULE 313
#define SYS_BPF 321
#define SYS_PTRACE 101
#define SYS_OPENAT 257
#define SYS_EXECVEAT 322

static __inline int guard_is_watched(long nr)
{
    return nr == SYS_EXECVE || nr == SYS_EXECVEAT ||
           nr == SYS_PTRACE || nr == SYS_OPENAT ||
           nr == SYS_CONNECT || nr == SYS_MOUNT ||
           nr == SYS_INIT_MODULE || nr == SYS_FINIT_MODULE ||
           nr == SYS_BPF;
}

static __inline int guard_starts_with(const char *s, const char *prefix)
{
    int i = 0;
    while (prefix[i]) {
        if (s[i] != prefix[i])
            return 0;
        i++;
    }
    return 1;
}

static __inline int guard_is_sensitive_path(const char *path)
{
    return guard_starts_with(path, "/etc/shadow") ||
           guard_starts_with(path, "/etc/gshadow") ||
           guard_starts_with(path, "/etc/sudoers") ||
           guard_starts_with(path, "/root/.ssh/") ||
           guard_starts_with(path, "/proc/kcore") ||
           guard_starts_with(path, "/proc/kmsg");
}

#endif

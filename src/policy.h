#ifndef POLICY_H
#define POLICY_H

/* x86_64 syscall numbers. */
#define SYS_EXECVE 59
#define SYS_PTRACE 101
#define SYS_OPENAT 257
#define SYS_EXECVEAT 322

static __inline int guard_is_watched(long nr)
{
    return nr == SYS_EXECVE || nr == SYS_EXECVEAT ||
           nr == SYS_PTRACE || nr == SYS_OPENAT;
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

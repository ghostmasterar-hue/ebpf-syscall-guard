#ifndef EVENT_H
#define EVENT_H

struct guard_event {
    unsigned long long ts_ns;
    unsigned int pid;
    unsigned int tid;
    unsigned int uid;
    unsigned int gid;
    long syscall_nr;
    char comm[16];
    char path[128];
    unsigned short family;
    unsigned short port;
    unsigned char addr[16];
};

#endif

# eBPF syscall guard

A small native C tool. It uses eBPF to watch risky Linux syscalls.

It reports:

- `execve` and `execveat`, with the program path
- `ptrace`
- `openat` for a few sensitive paths, like `/etc/shadow`
- `connect`, with destination IP and port
- `mount`, `init_module`, and `finit_module`
- `bpf`, when a process uses eBPF

Each event is one JSON line.

If a process opens a sensitive file and connects within ten seconds,
you also get a `sensitive_then_connect` alert.

## Build

You need `clang`, `gcc`, and `python3`. You do not need libbpf.

```sh
make
make test
```

## Run

eBPF needs root, or `CAP_BPF` and `CAP_PERFMON`.

```sh
sudo ./syscall-guard
sudo ./syscall-guard --duration 10
sudo ./syscall-guard --pid 1234
sudo ./syscall-guard --uid 1000
sudo ./syscall-guard --comm curl
```

Stop it with Ctrl-C.

## Notes

- This is for x86_64 Linux.
- It watches every online CPU.
- It only watches. It does not block anything.
- Paths are read at syscall entry, so a path can still change later.
  Treat events as a signal, not proof.

# Changelog

## 0.0.6

- Now watches every online CPU.
- Events on other cores are no longer missed.

## 0.0.5

- Adds user and process name filters.
- Use `--uid` or `--comm`.

## 0.0.4

- Warns when a process opens a sensitive file, then connects.
- The warning window is ten seconds.

## 0.0.3

- Connect events now show IP and port.
- IPv4 and IPv6 are supported.

## 0.0.2

- Also watches network connects.
- Also watches mounts and kernel module loads.
- Also watches new eBPF programs.

## 0.0.1

- First eBPF syscall guard.
- Watches exec, ptrace, and sensitive file opens.
- Prints one JSON line per event.

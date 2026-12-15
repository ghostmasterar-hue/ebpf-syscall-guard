# Verification

Checked on 15 December 2026.

- The eBPF program compiled with clang.
- The C loader compiled with gcc.
- `make test` passed.
- The self-test found 234 embedded BPF instructions.

Not checked yet:

- Loading the program in the kernel.
- Seeing real events.

The test machine did not allow eBPF map creation.
It returned `Operation not permitted`.
Run it on a normal Linux host with root to finish the check.

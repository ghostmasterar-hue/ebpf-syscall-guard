CC ?= gcc
CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra -std=c11

all: syscall-guard

src/guard.bpf.o: src/guard.bpf.c src/event.h src/policy.h
	$(CLANG) -O2 -target bpf -Wall -Wextra -c $< -o $@

src/guard_bpf.h: src/guard.bpf.o tools/embed_bpf.py
	python3 tools/embed_bpf.py $< $@

syscall-guard: src/main.c src/alert.h src/event.h src/policy.h src/guard_bpf.h
	$(CC) $(CFLAGS) -Isrc src/main.c -o $@

test: syscall-guard
	./syscall-guard --self-test

clean:
	rm -f syscall-guard src/guard.bpf.o src/guard_bpf.h

.PHONY: all test clean

# eBPF build and verifier notes

The Makefile generates `vmlinux.h` from kernel BTF, builds the little-endian BPF objects with Clang and generates the libbpf skeleton. The tracepoint context uses a BTF-described `trace_event_raw_sys_enter`. The generated headers and binaries stay in `build/`. The compiler treats the generated headers as system headers because different kernel BTF dumps can emit declarations that produce warnings. Project sources still compile with `-Werror`. An explicit `BTF=/path/to/vmlinux` can be used for compilation.

## A verifier error caught in development

The first build used the same variable for a map key by address and as the rule array index. The compiler reloaded the index from the stack after the helper call. The verifier treated it as an unbounded scalar and rejected the resulting map value read. The current code passes a separate counter key by address and retains the compile-time hook index. All four programs loaded on Linux 6.6 WSL2. The same embedded CO-RE object also passed the live tests inside a guest running Ubuntu kernel `6.8.0-155-generic`.

The exact-path comparison uses a bounded loop of at most 96 steps. The ring-buffer reservation size is constant, and every successful reservation reaches `bpf_ringbuf_submit`. [Kernel BPF ring buffer documentation](https://docs.kernel.org/bpf/ringbuf.html)

## Check a Linux environment

```bash
test -r /sys/kernel/btf/vmlinux
sudo test -r /sys/kernel/tracing/events/syscalls/sys_enter_execve/format
sudo make integration
```

The live test attaches all four programs and shows the loader diagnostics if a program fails to load. On Ubuntu, the generic `bpftool` wrapper can expect a tool binary matching `uname -r`. The Makefile selects an installed Ubuntu binary under `/usr/lib/linux-tools/` when that wrapper is detected. Set `make BPFTOOL=/path/to/bpftool` to override it. Kernel config and privileges determine runtime support even if compilation succeeds.

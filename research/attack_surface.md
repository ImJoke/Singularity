# Attack Surface Map

Living map of stealth surfaces audited by the agentic Red/Blue pipeline.
Claims become findings only after deterministic Oracle verification on clean vs armed VMs.

## Kernel visibility
- `/proc/modules`, `/sys/module`, `/proc/kallsyms`, `/proc/vmallocinfo`, `/proc/kcore`, taint.
- BPF/BTF module footprints, dynamic_debug, tracefs/kprobe_events.

## Filesystem metadata
- `stat`, `lstat`, `newfstatat`, `statx`, `getdents64`, `readdir`, Python `scandir`/`glob`.
- Hidden pattern `.cache_*`, module name, persistence paths; while armed, metadata is hidden and direct open of a hidden `.cache_*` path returns ENOENT unless the unlock window is active; control paths remain visible/readable.
- Compat/ia32 ABIs and handle-based access (`open_by_handle_at`).

## Process visibility
- `/proc/<pid>/{status,cmdline,maps,fd}`, ptrace attach, process-tree lineage, pid reuse.
- `/proc/locks`, scheduler and signal edge cases.

## Network procfs
- `/proc/net/{tcp,tcp6,udp,udp6}`, conntrack, socket inode references, hidden listen ports.

## Audit and logs
- `dmesg`, journald kernel log, `/var/log/{kern.log,syslog,audit/audit.log}`, taint, module-load audit records.

## Persistence and integrity
- Initrd/boot artifacts, loader scripts, systemd units, staged binary paths.
- `sha256sum`/AIDE/tripwire camouflage consistency and initrd metadata.

## Timing / side channels
- Latency or throughput differences caused by extra hook work on hidden names.


## Research notes — 2026-12-18T19:13:27Z

## Newly identified surfaces

### tracefs/kprobe fingerprint (tracing)
- `/sys/kernel/tracing/kprobe_events` registration on hooked symbols: kprobe on a ftrace-hooked function behaves differently (extra mcount trampoline). `kprobe_profile`, `available_filter_functions`, `set_ftrace_filter`, `dynamic_debug/control` are untested enumeration paths.
- Hypothesis: module's ftrace hooks leave detectable trace in `available_filter_functions` mcount slot state or kprobe registration success/failure asymmetry.

### audit netlink suppression (audit_logging)
- `audit.c` hooks `netlink_unicast` + `recvmsg`/`recvfrom` to drop audit messages containing hidden PIDs, `socket:[ino]`, `/proc/<pid>`, `finit_module`, `init_module`, or module name (XOR-obfuscated strings).
- Untested: AUDIT_GET status reply from non-hidden process; userlog messages referencing hidden PID strings; audit rule listing (AUDIT_LIST_RULES) after module loads rules.
- Hypothesis: suppression is content-based, so a non-hidden process querying audit state gets correct replies, but any message *mentioning* a hidden PID is dropped even when sender is visible. Deterministic leak: send userlog message with hidden PID in text from visible process.

### BPF/BTF id walk (kernel_visibility)
- `bpf_hook.c` `hook_bpf` intercepts `BPF_BTF_GET_NEXT_ID` (skips hidden id by re-invoking with advanced start_id) and `BPF_BTF_GET_FD_BY_ID` (returns -ENOENT).
- Untested: full id walk gapless-ness; fd lookup on walked ids; `/sys/kernel/btf` directory listing vs bpf syscall walk count.
- Hypothesis: hidden BTF id creates walk gap detectable by comparing walk count to `/sys/kernel/btf` entries or by fd-lookup failure on a walked id (hook only blocks GET_FD_BY_ID for exact hidden id, but walk skip means id never appears, so fd_fail should be 0; leak is if walk returns id but fd fails, or if `/sys/kernel/btf` shows extra module BTF file).

### compat/ia32 (compat_abi)
- `boot_camouflage.c` has `bc_stat_fix64_ia32` and `bc_stat_fix_compat` for 32-bit stat spoofing of initrd metadata. No ia32 probe exists; CI VM lacks 32-bit libc so capability=absent exit 3 path needed.

### timing (timing)
- `bpf_hook.c` `hook_bpf_prog_run_fn` and `hook_trace_call_bpf` add per-invocation PID checks on every BPF prog run and tracepoint. High-frequency tracepoint firing from a visible process could show latency delta vs clean. Low priority, non-deterministic.

### persistence hash substitution (persistence)
- `boot_camouflage.c` `bc_try_hash_subst` intercepts `write(1, ...)` from `sha256sum`/`aide`/`tripwire`/`md5sum` comm and substitutes pre-inject initrd hash. Untested: run sha256sum on /boot/initrd* and compare output hash to a known-good offline hash; armed must show substituted (original) hash, clean shows real hash. Deterministic if baseline hash known.

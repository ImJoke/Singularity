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
- `/proc/net/sockstat` `TCP: inuse N` counts hidden C2 sockets (hash-table count) while
  `ss` output hides them → weak counting delta, no identification (accepted known-weak;
  no raw/ping/packet sockets exist in the beacon path so `/proc/net/{raw,ping,packet}`
  have no hidden rows).

## Audit and logs
- `dmesg`, journald kernel log, `/var/log/{kern.log,syslog,audit/audit.log}`, taint, module-load audit records.

## Persistence and integrity
- Initrd/boot artifacts, loader scripts, systemd units, staged binary paths.
- `sha256sum`/AIDE/tripwire camouflage consistency and initrd metadata.

## Timing / side channels
- Latency or throughput differences caused by extra hook work on hidden names.


## Research notes — 2026-12-19T04:32:07Z

## Newly identified surfaces and hypotheses

### Tracing control files
- `/sys/kernel/tracing/kprobe_events`, `available_filter_functions`, and `/sys/kernel/debug/dynamic_debug/control` may expose hooked symbol names or registration artifacts. The module hooks many symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, `perf_event_output`, `bpf_iter_run_prog`, etc.); tracefs control files are a low-noise enumeration path that does not require auditd or 32-bit support. Hypothesis: while armed, hidden-pattern or module-name strings must not appear in these files; a control symbol must remain visible to prove readability. If tracefs is absent, report capability=absent rather than passing vacuously.

### BPF/BTF enumeration
- `bpf_hook.c` filters `BPF_BTF_GET_NEXT_ID` and `BPF_BTF_GET_FD_BY_ID` only when `nch_hidden_btf_id` is set. `/sys/kernel/btf` filenames and raw `bpf(BPF_BTF_GET_NEXT_ID)` walks are independent enumeration paths. Hypothesis: while armed, no BTF object name matching hidden patterns or the module name is enumerable, while `vmlinux` remains enumerable as a control. This catches gaps where the hidden id is not populated or the filter misses a path.

### Audit netlink socket inode consistency
- `audit.c` tracks hidden socket inodes by scanning hidden process fds and blocks audit messages referencing them, but `/proc/net/netlink` and `/proc/<pid>/fd` are separate enumeration paths. Hypothesis: while armed, a hidden process's netlink audit socket inode must not appear in `/proc/net/netlink` or `/proc/<pid>/fd`, while a control netlink socket remains visible. This targets the gap between socket inode tracking and procfs enumeration.

### Compat/ia32 and handle-based access
- Existing backlog items remain valid but are lower priority on the CI VM because 32-bit libc/busybox and `CAP_DAC_READ_SEARCH` may be absent; probes must report capability=absent rather than passing vacuously.

### Timing side channels
- Latency differences from extra hook work on hidden names are real but non-deterministic; keep as backlog until a deterministic statistical probe can be validated across repeated clean runs.

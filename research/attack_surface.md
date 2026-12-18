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


## Research notes — 2026-12-18T21:42:35Z

## Newly identified surfaces

### Tracing / tracefs / debugfs
- `/sys/kernel/tracing/kprobe_events`, `kprobe_profile`, `available_tracers`, `dynamic_debug/control` (and debugfs equivalents) may expose hook symbol names or module text. The module hooks `audit_log_start`, `netlink_unicast`, `bpf_ringbuf_submit`, `perf_event_output`, `bpf_iter_run_prog`, `trace_call_bpf`, and many `bpf_trace_run*` functions; any of these names appearing in tracefs control files while armed is a leak. Clean baseline must also be fingerprint-free.

### BPF/BTF id walk
- The module hides one BTF id via `BPF_BTF_GET_NEXT_ID` skip and `BPF_BTF_GET_FD_BY_ID` ENOENT. A gapless id walk (ids must be 1..N contiguous) plus per-id `/sys/kernel/btf/<id>` name read verifies no hidden BTF object is reachable and no fingerprint appears. A gap in the sequence or a fingerprint in any BTF name is a leak.

### Audit netlink direct query
- auditd is absent on the CI VM, but a raw `NETLINK_AUDIT` socket can still issue `AUDIT_GET` / `AUDIT_LIST_RULES`. The module's `netlink_unicast` hook drops replies mentioning hidden pids, `/proc/<pid>` paths, socket inodes, `finit_module`/`init_module`, or the module name. Direct queries must return structurally valid, fingerprint-free replies. A control `NETLINK_SOCK_DIAG` query must still succeed while armed, proving the netlink path is selectively filtered rather than globally dead (a dead socket would break other userspace tools and is itself a detectable side effect).

### Hypotheses
- If the module's `netlink_unicast` hook consumes an skb for a blocked audit reply, the netlink portid may see a short read or timeout rather than a clean NLMSG_ERROR; this behavioral difference (timeout vs structured error) is itself a deterministic clean-vs-armed signal.
- The BTF id skip logic re-invokes `orig_bpf` with `start_id` advanced past the hidden id; if the hidden id is the last allocated, the skip loop may return ENOENT early, truncating the walk. A walk that ends earlier than the number of `/sys/kernel/btf/` entries in sysfs is a leak.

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


## Research notes — 2026-12-19T02:59:01Z

## Tracing / tracefs (new)
- `/sys/kernel/tracing/kprobe_events`, `/sys/kernel/debug/kprobes/list`, `/sys/kernel/tracing/enabled_functions`: module registers kprobes on `audit_log_start`/`netlink_unicast` (3.10 int3 backend, >=4.17 ftrace backend). If kprobe registration is not hidden or unregistered, these files list hook symbols while armed. Probe compares armed vs clean listing.
- ftrace `enabled_functions` exposes IPMODIFY slots on `__x64_sys_write`, `__x64_sys_bpf`, etc. Count of enabled functions armed vs clean is a fingerprint.

## Audit netlink query path (new)
- Module hooks `netlink_unicast` (kernel->user) and `audit_log_start`, but userspace->kernel queries (AUDIT_GET, AUDIT_LIST_RULES) travel a different path (netlink_rcv_skb -> audit_receive_msg). Reply payloads could carry hidden pid references in rule dumps or status. Probe issues raw netlink queries and dumps replies for marker grep.

## BPF BTF enumeration edge (new)
- `hook_bpf` BPF_BTF_GET_NEXT_ID skip logic re-invokes orig with advanced start_id. Edge cases: hidden id last in idr (ENOENT divergence), BPF_BTF_GET_FD_BY_ID -ENOENT vs clean fd. Probe enumerates full BTF id set armed vs clean; sets must differ only by hidden id.

## Backlog additions
- `/sys/kernel/tracing/dynamic_debug/control`: module debug lines if CONFIG_DYNAMIC_DEBUG and module uses pr_debug.
- `/proc/kallsyms` cross-check for ftrace hook trampoline symbols (ftrace_ops symbols) while armed.
- perf_event mmap ring buffer: hidden process events suppressed at submit, but mmap'd buffer from before hook install may retain earlier records.

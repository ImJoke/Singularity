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


## Research notes — 2026-12-18T22:47:32Z

## Newly identified surfaces

### BPF/BTF enumeration
- `BPF_BTF_GET_NEXT_ID` walk filtered only when `nch_hidden_btf_id` set; verify idr walk skips module BTF.
- `BPF_MAP_GET_NEXT_ID` / `BPF_PROG_GET_NEXT_ID` unfiltered — hidden-process-owned maps/progs may leak.
- `/sys/kernel/btf/<module>` sysfs entry must be absent while armed.

### Tracing / kprobe footprint
- ftrace hooks on `audit_log_start`, `netlink_unicast`, `bpf_*`, `perf_event_output` may appear in `available_filter_functions`, `kprobe_events`, `dynamic_debug/control`.
- Check `/sys/kernel/tracing` and `/sys/kernel/debug/tracing` for hook symbol names.

### Audit netlink suppression
- `hook_netlink_unicast` drops payloads containing `finit_module`/`init_module`/module name; verify NETLINK_AUDIT socket receives no module-load records while armed.
- `hook_audit_log_start` returns NULL for hidden processes; verify audit log file and dmesg have no module banners.

### Process visibility
- `/proc/locks` owner pid field for hidden PID holding a lock.
- `/proc/<pid>/fd` symlink targets for hidden processes.

### Filesystem metadata
- `statfs` free-inode delta for hidden-named artifacts (use non-hidden control names only).
- Compat/ia32 `stat` path parity (`bc_stat_fix_compat`).

### Timing side channel
- Extra ftrace hook work on hidden names may produce measurable latency delta; low priority, non-deterministic.

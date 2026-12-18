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


## Research notes — 2026-12-18T23:25:58Z

## Newly identified surfaces

- **sock_diag netlink**: audit.c filters NETLINK_SOCK_DIAG/NETLINK_NETFILTER recvmsg only on <4.17; >=4.17 audit hooks are ftrace only on audit_log_start/netlink_unicast. Raw inet_diag dump is thus an uncovered visibility path for hidden PIDs/ports. Probe: research_network_sock_diag_honesty.
- **statfs free inode delta**: hiding stat/readdir does not adjust statfs. Non-hidden control allocations must reflect in f_ffree. Probes must never use hidden-pattern names (armed anti-leak gate returns ENOENT). Probe: research_fs_statfs_free_inode_control.
- **ptrace visibility**: hidden open under PTRACE_SYSCALL must agree with direct open. Mismatch exposes per-hook divergence. Probe: research_trace_ptrace_open_hidden_consistency.
- **/proc/locks, /proc/vmallocinfo**: known-denied when armed; keep cross-check for clean/armed consistency.
- **beacon kthread blend-in**: renamed `kworker/u16:0` may duplicate existing kworker names or show anomalous state; low priority.
- **BPF BTF**: only one cached `nch_hidden_btf_id` filtered; enumeration surface stays candidate when BPF is available.

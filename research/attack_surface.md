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


## Research notes — 2026-12-19T01:01:50Z

## BPF BTF enumeration
- `/sys/kernel/btf/` names and BPF_BTF_GET_NEXT_ID idr walk: `hook_bpf` filters only cached `nch_hidden_btf_id`; verify enumeration skips all module id ranges.

## dynamic_debug / tracefs
- `/sys/kernel/debug/dynamic_debug/control`, `tracefs/kprobe_events` can leak module symbols if pr_debug or kprobe registrations exist. Check every kernel; exit 3 when debugfs/tracefs absent.

## Process lineage procfs
- `/proc/<pid>/fd`, `maps`, `cmdline`, `status` for children of hidden processes; children inherit hidden_pids via add_child_pid but socket inodes are only scanned in audit path. Test direct enumeration.

## Sock diag paths
- `NETLINK_SOCK_DIAG` recvmsg/recvfrom hook filters specific protocols; verify inet_diag/unix_diag dump paths with multiple iovecs and different families.

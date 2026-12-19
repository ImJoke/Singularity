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


## Research notes — 2026-12-19T02:44:51Z

## Newly identified surfaces

### Tracing (tracefs/kprobe_events)
- `/sys/kernel/tracing/kprobe_events` registration + trace output: hook symbols or unresolved module symbols may appear in trace. audit.c installs kprobes on audit paths (3.10, >=4.17); trace output may capture hook frames.
- dynamic_debug control (`/sys/kernel/debug/dynamic_debug/control`): module debug lines may list hook function names.

### Audit netlink userspace path
- audit.c hooks `netlink_unicast` (kernel->user) and `audit_log_start`, but a userspace raw netlink client (AUDIT_GET, AUDIT_LIST_RULES) exercises the reply path directly. Reply suppression or counter gaps detectable without auditd.
- Blocked audit messages leave sequence gaps in netlink reply stream.

### BPF/BTF id walk
- bpf_hook.c filters `BPF_BTF_GET_NEXT_ID` by forwarding start_id past hidden id. Walk consistency (monotonic, single gap) testable via raw bpf syscall; double-skip or non-monotonic walk = leak.
- `BPF_BTF_GET_FD_BY_ID` returns -ENOENT for hidden id: direct fd lookup of guessed id is a probe vector.

### Compat/ia32 (uncovered, no 32-bit runtime on CI VM)
- ia32 stat/fstatat/openat2 paths: hiding_stat.c has `bc_stat_fix64_ia32` and compat_stat fix, but no 32-bit binary on CI VM to exercise. Backlog only.

### Process lineage
- `/proc/<pid>/status` PPid chain: hidden process children may appear in parent's `/proc/<pid>/task/<tid>/children` file (not hooked in visible sources).

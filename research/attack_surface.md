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


## Research notes — 2026-12-19T06:55:09Z

## Newly identified surfaces

### Process visibility / fd inheritance
- `audit.c` hides socket inodes by walking hidden/child task fd tables, but a socket fd passed to a visible process (fork/SCM_RIGHTS) can still expose `socket:[inode]` in `/proc/<visible>/fd/N` while the matching `/proc/net/*` row is suppressed. This is a stable inode leak that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode`.
- `/proc/<pid>/fdinfo/N` and `/proc/net/sockstat` inode references are secondary consistency checks.

### Tracing / BPF
- tracefs `kprobe_events`, `enabled_functions`, and `available_filter_functions` can reveal ftrace/kprobe hook symbols installed by the module. Probe: `research_tracing_kprobe_events_footprint`.
- BPF BTF id walk (`BPF_BTF_GET_NEXT_ID`) and `/sys/kernel/btf/*` enumeration are filtered by `bpf_hook.c` only for `nch_hidden_btf_id`; verify no module BTF name leaks. Probe: `research_kernel_visibility_btf_id_walk`.
- BPF map key filtering (`bpf_map_lookup_elem`/`update_elem`) for hidden PIDs is a separate path from ringbuf suppression; test with a user-created array map keyed by a hidden PID.

### Compat / ia32
- `bc_stat_fix_compat` and `bc_stat_fix64_ia32` exist but the CI VM has no 32-bit libc/busybox; do not propose a probe that would be vacuous. If a 32-bit static binary is later added, test `stat64`/`fstatat64`/`openat2` parity against hidden-pattern names.

### Timing / side channels
- Extra ftrace hook work on hidden names may produce measurable latency deltas; low priority and hard to make deterministic without timing output, so keep as backlog only.

### Audit
- `audit.c` suppresses `finit_module`/`init_module` and module-name audit payloads; auditd is absent on the CI VM, so netlink audit suppression is only testable via raw netlink socket if a helper is added. Keep as backlog.

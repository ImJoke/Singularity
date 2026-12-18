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


## Research notes — 2026-12-18T16:43:35Z

## New surfaces (from hook review)

- **Compat/ia32 stat tier.** `bc_stat_fix_compat` and compat stat paths exist, but hidden-pattern matching in `hiding_stat` is in `__x64_sys_*` wrappers. A 32-bit stat/newfstatat/openat via int 0x80 or ia32 syscall table may bypass F2 path-name concealment. Test only when 32-bit busybox or ia32 libc is present.
- **statx stx_attributes.** `bc_statx_fix` patches size/blocks/ctime but not `stx_attributes`/`stx_mask`. Attribute-bit deltas leak inode rewriting.
- **Secondary proc views.** `/proc/locks` owner PIDs, `/proc/sched_debug`, `/proc/<pid>/sched` are not spawned through the hidden PID filter path. `beacon.c` renames a kthread to `kworker/u16:0`, which sits in `/proc/sched_debug` unless stripped.
- **Audit id 328.** `should_block_audit_msg` blocks payload strings `finit_module`/`init_module`, but netlink header-level dispatch may still emit an audit record. Also the first insmod before hooks are installed fires an un-suppressed record.

## Hypotheses

1. Armed suppress of `/proc/locks` and `/proc/sched_debug` exists but is partial — hidden `kworker` name may remain.
2. `audit_log_start` kprobe returns `NCH_HIDE_ZERO` only on `is_current_process_hidden()`; the initial insmod runs before `add_hidden_pid`, so an audit 328 record exists.
3. `open_by_handle_at` after a clean-content export bypasses path-name-based concealment; needs CAP_DAC_READ_SEARCH.
4. `bpf_seq_write`/`bpf_seq_printf` filter first 16 u32s only — PID deeper in a struct (e.g. `bpf_sk_storage`) may leak.

## Determinism rules

- Probes branch on `$PROBE_MODE`; clean always exits 0 (no comparison-only failures).
- Marker bytes built with `printf '\x..'`, never via a pipe.
- No timing/PID/inode printed to stdout.

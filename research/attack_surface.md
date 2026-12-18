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


## Research notes — 2026-12-18T22:57:47Z

## New surfaces from hook source review

### Process visibility
- beacon.c renames hidden kthread to `kworker/u16:0`, colliding with real kworkers. Duplicate comm count is a direct probe target.
- audit.c scans hidden/child FDs per audit msg for socket inodes; sockets opened before hiding escape the `hidden_socket_inodes` set until a later audit triggers rescan.

### BPF
- `hook_bpf_map_lookup_elem` nulls any u32 key in `[1, PID_MAX_VALUE)` matching a hidden PID for ALL maps (not just procinfo). User-created maps hit the same filter.
- `hook_bpf` BTF id walk rewrites `start_id` and re-invokes; a persistent hidden id can tight-loop bpftool.
- `___bpf_prog_run` returns 0 for hidden current — eBPF probe return observable.

### Persistence / integrity
- `boot_camouflage` spoofs stat only for exact baseline `ino+dev`. Re-created initrd, copied initrd, or initrd on different mount escapes.
- Write-hook substitution keys off comm (sha256sum/aide/tripwire/md5sum); alternate comm (`sha256sum <(cat file)`) or libc-less readers bypass.

### Audit
- `hook_audit_log_start` returns NULL; callers may emit raw `audit: error` lines outside netlink, not filtered.
- `should_block_audit_msg` parses `pid=` text in payload; hex escapes/alternate field order may evade.

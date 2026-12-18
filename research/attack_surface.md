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


## Research notes — 2026-12-18T18:45:44Z

## Newly identified surfaces

- **Kernel log ring gap**: dmesg filtering may clear lines without clearing records counter. Probe compares raw `/dev/kmsg` record window against dmesg line count; single-record raw read is deterministic.
- **statx vs fstat coherence**: boot_camouflage patches stat() but not fstat(fd); any mismatch identifies active spoofing.
- **procfs self-consistency**: repeated `/proc` enumeration hash must be stable; nondeterminism leaks hide hook interference with readdir ordering.
- **Audit fork race**: audit_log_start suppression keyed on current hidden pid; fork-to-non-hidden-child escapes suppression (child pid not in hidden_pids) — worth separate empirical probe later.
- **Hidden-name O_CREAT inode consumption**: hidden-name creation is denied with ENOENT, but inode reservation behavior may still observably consume statfs free-inode slots; measure with non-hidden names only.

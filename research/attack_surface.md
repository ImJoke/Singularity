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


## Research notes — 2026-12-19T05:45:40Z

## Newly identified surfaces

### BPF/BTF idr walk
- `modules/bpf_hook.c` filters `BPF_BTF_GET_NEXT_ID`/`GET_FD_BY_ID` only for a single cached `nch_hidden_btf_id`. A full idr walk via raw `bpf(2)` plus `BPF_OBJ_GET_INFO_BY_FD` can reveal module BTF names if the cached id is stale or multiple BTF objects exist.
- Probe: `research_bpf_btf_idr_walk` (non-vacuous: exits 3 if bpf syscall unavailable).

### Tracefs / dynamic_debug footprint
- Ftrace hooks on `audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, and `__x64_sys_write` may leave entries in `kprobe_events`, `available_filter_functions`, or `dynamic_debug/control`.
- Probe: `research_tracing_kprobe_dynamic_debug` (exits 3 if tracefs absent).

### Process lineage ppid consistency
- Hidden processes are removed from `/proc`, but children may retain `ppid` pointing to a nonexistent PID. Walking `/proc/*/stat` and checking ppid resolution detects orphaned lineage.
- Probe: `research_process_lineage_ppid`.

### statfs free-inode delta
- Hidden files still consume inodes; `statfs` `f_ffree` deltas around hidden-pattern creation (using non-hidden control names) can reveal hidden inode consumption. Must treat armed denial of `O_CREAT` on existing hidden names as pass.

### /proc/locks and fdinfo socket inodes
- Hidden socket inodes are tracked in `audit.c` but `/proc/locks`, `/proc/<pid>/fdinfo/*`, and `/proc/net/sockstat` counts may still expose inode numbers or socket counts.

### Compat/ia32 and timing
- ia32 compat syscall parity cannot be exercised on the CI VM (no 32-bit libc/busybox); do not propose a vacuous probe.
- Timing side channels are noisy and non-deterministic; diagnostic only, not an assert probe.

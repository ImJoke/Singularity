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


## Research notes — 2026-12-19T03:47:03Z

## Newly identified surfaces

### BPF/BTF id enumeration
- `hook_bpf` filters `BPF_BTF_GET_NEXT_ID` only for a single `nch_hidden_btf_id`; full idr walk may still expose module BTF. `BPF_MAP_GET_NEXT_ID` / `BPF_PROG_GET_NEXT_ID` are **not hooked** — module's obf config map (ARRAY, key=4, val=8, max=1) is a fingerprint if enumerable.
- `BPF_OBJ_GET_INFO_BY_FD` on any leaked fd returns map name/type.

### Tracing
- ftrace hooks on `audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, `perf_event_output` may appear in `tracefs/kprobe_events` or `dynamic_debug/control`.

### Audit netlink direct
- `hook_recvmsg`/`hook_recvfrom` removed on >=4.17 (SSH hang). A userspace `NETLINK_AUDIT` listener may receive unfiltered audit records for hidden PIDs.

### /proc/locks
- Hidden-pattern file held with flock/fcntl lock appears in `/proc/locks` with inode; `hiding_stat` does not hook locks seq_file.

### Known-weak
- `/proc/net/sockstat` `TCP: inuse` counts hidden sockets (hash-table count) while `ss` hides them.

### Not proposed (capability absent on CI VM)
- ia32 compat stat parity (no 32-bit libc).
- Timing side channel (non-deterministic).

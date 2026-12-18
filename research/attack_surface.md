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


## Research notes — 2026-12-18T22:08:54Z

## Newly identified surfaces

### BPF/BTF enumeration
- `hook_bpf` filters `BPF_BTF_GET_NEXT_ID` only when `nch_hidden_btf_id` is set; `BPF_MAP_GET_NEXT_ID` / `BPF_PROG_GET_NEXT_ID` walks are unhooked. Hidden module maps/progs may appear in `bpftool map list` / `bpftool prog list`.
- BTF idr walk vs `/sys/kernel/btf` count mismatch is a deterministic leak signal.

### Tracing / tracefs
- ftrace/kprobe hooks on `audit_log_start`, `netlink_unicast`, `bpf_ringbuf_submit`, `perf_event_output` may be visible in `/sys/kernel/tracing/available_filter_functions` or `kprobe_events`.
- `dynamic_debug/control` may expose module source paths.

### Procfs locks
- `/proc/locks` lists inode numbers of flock/fcntl locks; `hiding_stat` does not filter this table. A hidden-pattern file held with a lock leaks its inode.

### Audit netlink multipart
- `hook_netlink_unicast` inspects only the first `nlmsghdr`; multipart `NLMSG_NEXT` payloads may bypass `should_block_audit_msg`.

### Process visibility
- `/proc/<pid>/stack`, `/proc/<pid>/wchan`, SysRq `t` dump may reveal hidden kthread (beacon renamed `kworker/u16:0`).

### Network
- `NETLINK_SOCK_DIAG` filter in `hook_recvmsg` may be bypassed via `MSG_PEEK`, multiple iovecs, or direct `sendmsg`/`recvmsg` without the hooked path.

### Filesystem
- `statfs` free-inode delta vs control names reveals hidden file creation (use non-hidden control names only).
- `/proc/self/mountinfo` may expose hidden-pattern mountpoints.

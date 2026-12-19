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


## Research notes — 2026-12-19T00:55:24Z

## Newly identified surfaces

### BPF/BTF (high)
- `hook_bpf` handles `BPF_BTF_GET_NEXT_ID` by advancing `start_id` once when the returned id equals the hidden id. If two hidden ids exist or id reuse occurs, enumeration can skip visible entries or spin. Probe checks returned next_id is strictly increasing/terminates, and in armed mode that any id returned by enumeration also succeeds `BPF_BTF_GET_FD_BY_ID` (hidden id must never be enumerated then ENOENT).

### Tracefs/kprobe footprint (medium)
- `kprobe_events`, `uprobe_events`, `available_filter_functions`, `enabled_functions`, `dynamic_events` may reveal hooked function names. Probe scans each for pattern bytes (built via and gated to exit 3 on capability absence).

### Network procfs counting delta (medium, accepted-weak)
- `sockstat` `TCP: inuse` is hash-table count that includes filtered rows, so `inuse - rows` can expose hidden listeners. Probe asserts delta <= 0 while armed (hidden sockets must not inflate the count).

### Task comm collision (medium)
- beacon kthread spoofs `kworker/u16:0`; duplicate comm in `/proc/*/comm` for a non-workqueue pid is a potential detection vector — follow-up enumeration.

### Audit multipart skb consumption (low, capability-gated)
- `hook_netlink_unicast` consumes the entire skb when one message in a multipart skb matches; co-located visible audit messages silently vanish. Needs CAP_AUDIT_CONTROL (likely absent in CI) — backlogged.

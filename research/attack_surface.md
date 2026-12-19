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


## Research notes — 2026-12-19T01:31:37Z

## Newly identified surfaces

### filesystem metadata: mode-bit masking
Stat hook blanks hidden path metadata but does not explicitly mask setuid/setgid bits. Compare hidden setuid file mode with visible control. If armed still reports 4755 through `stat`, that is a direct existence leak.

### filesystem metadata: statfs / free-inode delta
Hidden files still consume inodes. If `statfs` reports unchanged free counts across hidden-file creation, that is a weak leak. Only measure with non-hidden control names; hidden-name `O_CREAT` denial is expected armed behavior.

### tracing: perf/tracepoint footprint
`/sys/kernel/debug/tracing/available_events` and perf event enumeration may expose kprobe/ftrace hook names or module symbols. Only viable when tracefs present and `perf_event_paranoid` permits. Probe must exit 3 when capability absent.

### filesystem metadata: mountinfo / hidden directories
Hiding hooks cover regular files; directory names under hidden patterns may still appear in `/proc/self/mountinfo` or `stat` directory walks. Test hidden directory name visibility separately from file names.

### process visibility: /proc/locks and comm
Hidden kthreads renamed to `kworker/u16:0` can collide with legitimate workers. Enumerate `/proc/<pid>/comm` for duplicate names and `/proc/locks` for hidden inode references.

### audit: finit_module records
Audit subsystem absent on CI guest, so this cannot be validated non-vacuously there. Keep in backlog until audit-capable image exists.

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


## Research notes — 2026-12-18T07:20:16Z

## Newly identified surfaces

### Tracing
- `tracefs/kprobe_events`, `dynamic_debug/control`, `available_filter_functions` must not show hook symbols (`hook_audit_log_start`, `hook_netlink_unicast`, `hook_bpf`, `hook_bpf_ringbuf_*`, `hook_perf_event_output`). Audit.c registers kprobes on 3.10 and >=4.17; on Ubuntu 4.4.x they skip (FTRACE kprobes on audit path break SSH in probe stage).
- `perf_event_output` and `bpf_ringbuf_*` are filtered, but only for matching event shapes; test raw ringbuf dump via another reader.

### BPF/BTF
- bpf_hook only filters `nch_hidden_btf_id` in `BPF_BTF_GET_FD_BY_ID` and `BPF_BTF_GET_NEXT_ID`; walk all BTF ids. Also `/sys/kernel/btf/<module>` (5.4+ with CONFIG_DEBUG_INFO_BTF_MODULES).
- bpf_hook table is empty on <4.17 — BPF event hiding is absent on kprobe backend.

### NETLINK_SOCK_DIAG
- `recvmsg`/`recvfrom` filters only when `comm==systemctl` for AF_UNIX D-Bus, and only NETLINK_SOCK_DIAG/NETFILTER for netlink. Any other consumer (`ss`, `lsof`, `ip`) uses `NLM_F_DUMP` via `recvmsg` from non-systemctl comm; the filter hook only reruns `fh_install` on >=4.17 with the comm gate in `hook_recvmsg` -> check `iproute2` visibility of hidden listen port.

### Initrd hash camouflage
- `bc_try_hash_subst` rewrites only 64-hex tokens plus AIDE "SHA256"/"Size" lines; non-64hex tools (b2sum, crc32) and out-of-band content (file size via `stat`/`od`) should reveal the injected initrd. Test `stat` size vs `sha256sum` output and `b2sum`.

### Taint clear consistency
- `clear_taint_dmesg.c` hooks `__x64_sys_read`. `syslog(2)` (`klogctl` SYSLOG_ACTION_READ_ALL) is a different path; verify both expose consistent taint state.

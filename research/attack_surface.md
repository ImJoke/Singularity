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


## Research notes — 2026-12-19T04:01:25Z

## Newly identified surfaces

### Tracing / BPF
- `available_filter_functions`, `kprobe_events`, `dynamic_debug/control` expose ftrace/IPMODIFY hook targets (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, `__x64_sys_bpf`). The module scrubs BTF ids but does not appear to scrub these lists.
- BTF id walk (`BPF_BTF_GET_NEXT_ID`) only filters a single cached `nch_hidden_btf_id`; a second BTF object or stale id after reload would leak.

### Procfs counting
- `/proc/net/sockstat` `TCP: inuse` counts hash-table entries, so hidden C2 sockets create a weak counting delta vs visible `/proc/net/tcp` rows.
- `/proc/locks` lists lock owners by PID; hidden PIDs holding locks would leak.

### Persistence / integrity
- `bc_try_hash_subst` is comm-gated (`sha256sum`/`aide`/`tripwire`/`md5sum`) and token-gated (`initrd`, `SHA256`, `Size`). A hash computed by `python3 hashlib`, `openssl dgst`, or busybox with a different comm bypasses substitution and reveals the real initrd hash.

### Audit netlink
- Suppression is substring-based over netlink payloads; fragmented or differently-fielded messages mentioning hidden PIDs/socket inodes could bypass.

### Compat ABI
- ia32 stat/openat2 paths are hooked (`bc_stat_fix_compat`, `hook_bpf_ia32`) but untestable on the CI VM without 32-bit libc; mark capability=absent.

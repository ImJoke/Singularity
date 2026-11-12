# v8.5 validation — post critic-fix regression

Two cells re-certified on the v8.5 tree (tarball md5 141efd9377c50f44bf962ad44a4e6f0c):

| Cell | Kernel | Boot | Build | Battery |
|---|---|---|---|---|
| 4 | 5.10.0-46 (Debian 11) | fresh (stop→boot) | rc=0 ~260s | 13/13 ALL_PASS |
| 1 | 6.1.0-54 (Debian 12 base) | fresh (stop 4 → boot 1) | rc=0 | 13/13 ALL_PASS |

Empirical strings check on the fresh 5.10 .ko:
- SINGTRIG: 0 hits (was plaintext pre-v8.5 — critic T3 fixed)
- cache_helper / cache_sysdata: 0 hits

Fixes validated in these runs:
- should_hide_sock port+IP/LISTEN gating (F-grade mass-hiding)
- persistence artifact renames (.cache_* vocabulary)
- ICMP_MAGIC_PAYLOAD XOR obfuscation + precheck guard
- tracing_on read-side fake + per-file saved values
- audit.log/secure/messages rotations in read filter
- mod_tree gate on CONFIG_MODULES_TREE_LOOKUP (committed after these runs — needs re-validation)

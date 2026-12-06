# TODO — improvement loop (max 8 rounds; stop when all critics >=9/10, no P0/P1/P2)

Repo: /home/user/maldev/singularity. Implant runs only inside VM 102 (never the VPS host).
A round = fixes -> rebuild/deploy/VM battery -> commit+tag -> 5 fresh read-only critics

## Round 1 (v9.9) — scores
- [x] C2 9/10 (P3 only)
- [x] Tests 6/10 — P1: C19 non-falsifiable; P2: C2 skip, C16 control, C15 delta, member list
- [x] Hygiene 7/10 — P2: precheck shapes, setup MODULE_NAME, Quick Install, dropper, README 6.12, RESULTS
- [x] Persistence 7/10 — P1: uninstall without TRIGGER_SECRET leaves hook/payload; P2: ORDER, idempotency, ENOSPC, refresh, variants
- [x] Kernel 6/10 — P1: dirfd-relative lookups; P2: ia32 openat2/faccessat2, probes, oracle

## Fixes landed
- [x] v9.10 content protection (live initrd/zz-netcore write-intent) + locked update E2E (rc=0, payload, reboot armed, post-update 23/23)
- [x] v9.11 dirfd-aware should_hide_path_at/unlink_path_is_protected_at (all *at, x64+ia32), ENOENT not EPERM; battery C15/C16/C19 hardening; 24/24 + dirfd probes
- [x] v9.12 uninstall fail-closed (token verify, residue check), injector idempotent/ORDER/mkinitcpio/ENOSPC, refresh abort, stale-token guard, release-precheck shapes, setup/dropper/docs; C19 29/29
- [ ] Round-3 candidate (built, stashed): single unlock probe per syscall; prune zero-start_time pids — deploy/battery/commit after round-2 verdicts
- [ ] C20 hash-camouflage battery check (sha256 of the live initrd reports the baseline digest)
- [ ] exec/unlink existence oracle; fd/handle aliases; SELinux fake-enforce; ia32 write gap
- [ ] C2 fresh-insmod cell (armed mode skips C2 by design)
- [ ] dracut 3.10 / systemd 4.4 / BLS kernel-install evidence

## Round 2 — in progress
- [x] C2R2 spawned (revived)
- [x] TestsR2 spawned (revived)
- [x] HygieneR2 spawned
- [x] PersistR2 spawned
- [x] KernelR2 spawned (revived)
- [ ] Collect round-2 scores; if all >=9 and no P0/P1/P2 -> goal complete; else round 3

## Evidence (test/matrix/6.8/)
- battery-v9.11-24of24.log, battery-uninstall-v9.12-29of29.log, update-resilience-v9.10.log,
  v9.11-dirfd.log, v40-probes.log, battery-after-update-23of23.log, battery-v9.9-23of23.log,
  test/c2_negative_vm.log

# round 53 battery logs — per-kernel, run from an unarmed guest start
# (battery C2 insmod loads the module; pre-flight asserts kcore/taint baseline)
# Initial run (before observer.ko + auditctl staged on the guests):
#   6.8.0-147  : 41 pass / 0 fail / 4 skip
#   6.12.121   : 45 pass / 0 fail / 4 skip
#   5.4.0-216  : 38 pass / 0 fail / 6 skip
#   4.4.0-210  : 24 pass / 7 fail / 11 skip (first armed run for 4.4)
# Final run (observer.ko built per-kernel; auditd installed where possible):
#   6.8.0-147  : 44 pass / 0 fail / 2 skip  (C22 PASS, C24 PASS, C25 PASS)
#   6.12.121   : 48 pass / 0 fail / 2 skip  (C22 PASS, C24 PASS, C26 PASS)
#   5.4.0-216  : 41 pass / 0 fail / 4 skip  (C22 PASS, C24 PASS)
#   4.4.0-210  : 24 pass / 7 fail / 11 skip
# Remaining skips by design: signal-59 removed feature; bpftool/sysrq helpers
# absent on the guest; auditd unavailable on 6.8 pre-install (later fixed).
# Remaining 4.4 fails are documented P6 work (see commit 4c6cf4b).

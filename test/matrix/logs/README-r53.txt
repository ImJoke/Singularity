# round 53 battery logs — per-kernel, run from an unarmed guest start
# (battery C2 insmod loads the module; pre-flight asserts kcore/taint baseline)
# 6.8.0-147  : 41 pass / 0 fail / 4 skip  (battery-6.8-r53.log == bat68)
# 6.12.121   : 45 pass / 0 fail / 4 skip
# 5.4.0-216  : 38 pass / 0 fail / 6 skip
# 4.4.0-210  : 24 pass / 7 fail / 11 skip (first armed run for 4.4; see commit
#   4c6cf4b for the per-fix list and the remaining P6 gap)

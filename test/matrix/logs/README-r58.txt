# round 58 matrix — final code (r58, HEAD 64ee40d4d8)
# Fixes: initrd hook/injector remove staged hidden helpers after stager copy
#        (boot panic on update-initramfs); hiding_stat token-probe root creds
#        derived from PID1 on kernels >=5.4; battery cleans hidden ia32 marker
#        as root; c2_negative NCH_DIR corrected for release/checkout layout.

# Battery (root, armed start; full logs in test/matrix/logs/):
#   6.8.0-147    : 42 pass / 0 fail / 6 skip   [battery-6.8-r58.log]
#   5.4.0-216    : 39 pass / 0 fail / 8 skip   [battery-5.4-r58.log]
#   6.12.121     : 41 pass / 0 fail / 6 skip   [battery-6.12-r58.log]
#   4.4.0-210    : 31 pass / 0 fail / 12 skip  [battery-4.4-r58.log]
#   Skips are unavailable-feature/env cells, never failures; 0 kernel WARNING.

# E2E (armed, after clean install + reboot):
#   6.8  : e2e 9/0  [e2e-6.8-r58.log]  c2_negative ALL_PASS [c2-negative-6.8-r58.log]
#          update_e2e UPDATE_E2E_PASS [update-resilience-6.8-r58.log]
#   5.4  : e2e 9/0  [e2e-5.4-r58.log]  c2_negative ALL_PASS [c2-negative-5.4-r58.log]
#          update_e2e UPDATE_E2E_PASS [update-resilience-5.4-r58.log]
#   6.12 : e2e 9/0  [e2e-6.12-r58.log] c2_negative ALL_PASS [c2-negative-6.12-r58.log]
#          update_e2e UPDATE_E2E_PASS [update-resilience-6.12-r58.log]
#   4.4  : e2e 9/0  [e2e-4.4-r58.log]  c2_negative ALL_PASS [c2-negative-4.4-r58.log]
#          persistence shape: systemd (update_e2e not applicable)

# c2_negative uses NCH_DIR=$(pwd) in checkout/release layouts where
# c2_session.py is not at /tmp/tk. All four legs pass on every kernel:
# correct secret, wrong secret, tampered HMAC, 4000-line relay output.

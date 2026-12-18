# CI

Three gates:

| Workflow | Runner | What it runs |
|---|---|---|
| `.github/workflows/ci.yml` | `ubuntu-24.04` hosted | syntax checks, current-kernel `make release`, artifact presence |
| `.github/workflows/matrix-armed-hosted.yml` | `ubuntu-24.04` free GitHub-hosted | downloads cloud image, creates a disposable cell, builds in-guest, runs suite |
| `.github/workflows/matrix-armed.yml` | self-hosted labels `self-hosted,linux,x64,singularity-lab` | reusable per-cell build inside guest, battery/c2/e2e/update, persistence install + reboot |

## Free GitHub-hosted VM gate (start here)

`matrix-armed-hosted.yml` needs no self-hosted runner, no pre-created `/var/lib/vm-lab`, and no repository secret. Each matrix job runs on a disposable `ubuntu-24.04` runner:

1. Installs `qemu-system-x86`, `qemu-img`, `genisoimage`, `wget`.
2. Uses `/dev/kvm` when the hosted runner exposes it (chmod applied if root-only), otherwise falls back to TCG.
3. Downloads only the cloud image for that cell, creates the cell, prepares the baseline once in place (`CI_SNAPSHOT=none`), then runs `ci/run-cell.sh`.

Default targets in `ci/cells-hosted.txt` cover every supported kernel with a free auto-downloadable cloud image: `3.10:6` (CentOS 7), `4.4:10` (Ubuntu 16.04), `5.4:3` (Ubuntu 20.04), `5.10:4` (Debian 11), `5.15:5` (Ubuntu 22.04), `6.1:1` (Debian 12), `6.8:2` (Ubuntu 24.04), `6.12:9` (Debian 13). Matrix jobs run up to 4 at a time; TCG fallback on very old kernels can take most of the 6-hour job limit.

Invoke via Actions -> `armed-matrix-hosted` -> Run workflow, or add the `ci/armed-hosted` label to a PR. Optional `cells` override works as `target:cell` pairs (e.g. `6.8:2`).

Cell 7 (`4.4:7`, Photon 1.0) still needs a prebuilt `photon-1.qcow2`; override `cells` to `4.4:7` on a host that has it. Local wrapper for any hosted runner: `bash ci/run-hosted-cell.sh 2 all 6.8`.

## Self-hosted runner prerequisites

- Linux x86_64 runner with labels `self-hosted`, `linux`, `x64`, `singularity-lab`.
- `qemu-system-x86`, `qemu-img`, `genisoimage`, `openssh-client`; `/dev/kvm` readable/writable by the runner user (otherwise `run.sh` falls back to TCG).
- Runner user must read/write `LABROOT` (default `/var/lib/vm-lab`), including `id_ed25519`, `labN/disk.qcow2`, and `labN/port`.
- Optional repository secret `TRIGGER_SECRET` (exactly 32 safe ASCII chars). If absent, each job generates a random ephemeral secret for that build.

## Self-hosted one-time cell preparation

Cell numbers map to `lab/vm-setup.sh` cells in `ci/cells.txt`. Adjust the mapping to the cells that actually exist on the host, create each cell with `lab/vm-setup.sh cell N`, then snapshot its baseline once:

```bash
for c in 1 2 3 4 5 6 9 10; do
  bash lab/vm-setup.sh images "$c" && bash lab/vm-setup.sh cell "$c" && bash ci/prepare-cell.sh "$c"
done
# cells: 1=6.1, 2=6.8, 3=5.4, 4=5.10, 5=5.15, 6=3.10, 9=6.12, 10=4.4
# cell 7 (Photon 4.4) needs a prebuilt photon-1.qcow2 base image
```

`prepare-cell.sh` installs the matching kernel headers/toolchain and creates the `ci-clean` snapshot. Every `run-cell.sh` invocation stops the cell, reverts `ci-clean`, boots, builds, installs persistence, reboots where the suite needs it, and stops the cell on exit.

## Invocation

- Push/PR: hosted workflow only.
- Armed matrix: Actions -> `armed-matrix` -> Run workflow (`suite`: `all|battery|e2e|update|c2|regression`, optional `cells` override like `6.8:2 5.4:3`), weekly schedule, or add the `ci/armed` label to a PR. Default `ci/cells.txt` runs all eight supported kernels; each cell needs `bash lab/vm-setup.sh images <N>` and `cell <N>` plus `prepare-cell.sh <N>` once.
- Local single cell: `QEMU_ACCEL=kvm bash ci/run-cell.sh 2 all 6.8`.
- Local baseline snapshot: `bash ci/prepare-cell.sh 2`.

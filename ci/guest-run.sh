#!/usr/bin/env bash
# Run one CI phase INSIDE the target guest as the passwordless-sudo lab user.
# Phases: prepare | build | battery | c2 | install | e2e | update
set -euo pipefail

TREE="${TREE:-/home/lab/tk}"
LAB_ROOT="${LAB_ROOT:-/home/lab}"
ART="${LAB_ROOT}/ci-artifacts"
PHASE="${1:?usage: guest-run.sh <prepare|build|battery|c2|install|e2e|update>}"
LABEL="${LABEL:-$PHASE}"
mkdir -p "$ART"

log_run() {
    local name=$1; shift
    echo "=== ${name} ==="
    set +e
    "$@" 2>&1 | tee "${ART}/${name}.log"
    local rc=${PIPESTATUS[0]}
    set -e
    if [ "$rc" -ne 0 ]; then
        echo "=== FAIL ${name} rc=${rc} ==="
        exit "$rc"
    fi
    echo "=== PASS ${name} ==="
}

install_guest_deps() {
    local osid kver hdr
    osid=$(. /etc/os-release; echo "${ID:-unknown}")
    kver=$(uname -r)

    if [ "$osid" = centos ] || [ "$osid" = rhel ]; then
        if [ ! -d "/lib/modules/${kver}/build" ] || ! command -v make >/dev/null || ! command -v python3 >/dev/null; then
            sudo -n sed -i 's|^mirrorlist=|#mirrorlist=|; s|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo || true
            sudo -n yum install -yq epel-release >/tmp/apt.log 2>&1 || true
            # EPEL 7 is archived too; python3 lives there.
            sudo -n sed -i -E 's|^metalink=|#metalink=|; s|^#?baseurl=.*|baseurl=https://archives.fedoraproject.org/pub/archive/epel/7/$basearch|' /etc/yum.repos.d/epel*.repo || true
            sudo -n yum install -yq "kernel-devel-${kver}" make gcc perl python3 >>/tmp/apt.log 2>&1 || {
                echo "YUM_FAIL rc=$?"; tail -40 /tmp/apt.log; exit 1;
            }
        fi
        return
    fi

    if [ "$osid" = photon ]; then
        if [ ! -d "/lib/modules/${kver}/build" ]; then
            sudo -n tdnf install -yq "linux-dev-${kver}" make gcc tar python3 >/tmp/apt.log 2>&1 || {
                echo "tdnf header install failed (best effort; toolchain may be preinstalled)"; tail -20 /tmp/apt.log;
            }
        fi
        return
    fi

    hdr="linux-headers-${kver}"
    case "$kver" in *pve) hdr="pve-headers-${kver}" ;; esac
    if [ ! -d "/lib/modules/${kver}/build" ] || ! command -v make >/dev/null || ! command -v python3 >/dev/null || ! command -v git >/dev/null; then
        pkgs=("$hdr" make gcc perl python3 git libelf-dev)
        sudo -n apt-get update >>/tmp/apt.log 2>&1 || true
        if ! sudo -n apt-get install -yq --no-install-recommends --allow-unauthenticated "${pkgs[@]}" >>/tmp/apt.log 2>&1; then
            echo "apt install failed; trying EOL archive fallback" >>/tmp/apt.log
            if [ "$osid" = ubuntu ]; then
                sudo -n sh -c "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
                    [ -f \"\$f\" ] || continue
                    sed -i -E 's|https?://([a-z0-9.-]*archive\\.ubuntu\\.com|security\\.ubuntu\\.com)/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \"\$f\"
                done"
                sudo -n apt-get -o Acquire::Check-Valid-Until=false update >>/tmp/apt.log 2>&1 || true
                sudo -n apt-get install -yq --no-install-recommends --allow-unauthenticated \
                    -o Acquire::Check-Valid-Until=false "${pkgs[@]}" >>/tmp/apt.log 2>&1 || {
                    echo "APT_FAIL rc=$?"; tail -60 /tmp/apt.log; exit 1;
                }
            else
                sudo -n sh -c "for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
                    [ -f \"\$f\" ] || continue
                    sed -i -E 's|https?://([a-z0-9.-]*)\\.debian\\.org/debian|http://archive.debian.org/debian|g; s|security\\.debian\\.org|archive.debian.org|g' \"\$f\"
                done"
                echo "deb http://archive.debian.org/debian-security bullseye-security main" | \
                    sudo -n tee /etc/apt/sources.list.d/archive.list >/dev/null
                sudo -n apt-get -o Acquire::Check-Valid-Until=false update >>/tmp/apt.log 2>&1 || true
                sudo -n apt-get install -yq --no-install-recommends --allow-unauthenticated \
                    -o Acquire::Check-Valid-Until=false "${pkgs[@]}" >>/tmp/apt.log 2>&1 || {
                    echo "APT_FAIL rc=$?"; tail -60 /tmp/apt.log; exit 1;
                }
            fi
        fi
    fi
    [ -d "/lib/modules/${kver}/build" ] || { echo "headers still missing for ${kver}" >&2; exit 1; }
    command -v make >/dev/null || { echo "make missing after package install" >&2; exit 1; }
}

load_config() {
    [ -f "${TREE}/config.mk" ] || { echo "missing ${TREE}/config.mk" >&2; exit 1; }
    SECRET=$(awk '$1=="TRIGGER_SECRET"{print $3}' "${TREE}/config.mk")
    [ "${#SECRET}" -eq 32 ] || { echo "invalid TRIGGER_SECRET in config.mk" >&2; exit 1; }
    export TRIGGER_SECRET="$SECRET"
}

ensure_armed() {
    local armed
    sudo -n true || { echo "sudo -n unavailable" >&2; exit 1; }
    sudo -n sh -c ': > /tmp/.plain_ci_control' || { echo "/tmp not writable" >&2; exit 1; }
    sudo -n test -e /tmp/.plain_ci_control || { echo "control probe vanished" >&2; exit 1; }
    sudo -n rm -f /tmp/.plain_ci_control

    sudo -n sh -c ': > /tmp/.cache_ci_probe' || true
    if sudo -n test -e /tmp/.cache_ci_probe; then armed=0; else armed=1; fi
    sudo -n rm -f /tmp/.cache_ci_probe 2>/dev/null || true

    if [ "$armed" = 0 ]; then
        sudo -n env TRIGGER_SECRET="$SECRET" python3 "${TREE}/scripts/unlock.py" --write
        sudo -n env TRIGGER_SECRET="$SECRET" insmod "${TREE}/net_core_helper.ko"
        sudo -n env TRIGGER_SECRET="$SECRET" python3 "${TREE}/scripts/unlock.py" --remove
        sleep 3
        sudo -n sh -c ': > /tmp/.cache_ci_probe' || true
        if sudo -n test -e /tmp/.cache_ci_probe; then
            sudo -n rm -f /tmp/.cache_ci_probe 2>/dev/null || true
            echo "module did not arm/hide after insmod" >&2
            exit 1
        fi
        sudo -n rm -f /tmp/.cache_ci_probe 2>/dev/null || true
    fi
}

run_test() {
    local name=$1 script=$2
    log_run "$name" sudo -n env "TRIGGER_SECRET=${SECRET}" "NCH_DIR=${TREE}" \
        "C2_PORT=8443" "HIDDEN_PORT=19999" bash "${TREE}/${script}"
}

case "$PHASE" in
    prepare)
        log_run prepare install_guest_deps
        ;;
    build)
        load_config
        install_guest_deps
        cd "$TREE"
        # Decouple the listener port (8443) from the module's hidden port (19999),
        # matching the existing lab/battery contract.
        if grep -q -- '-DPORT=$(C2_PORT) -DHIDDEN_PORT=$(C2_PORT)' Makefile; then
            sed -i 's|-DPORT=$(C2_PORT) -DHIDDEN_PORT=$(C2_PORT)|-DPORT=19999 -DHIDDEN_PORT=19999|' Makefile
        fi
        log_run build make release RELEASE_ALLOW_DEFAULT=1
        [ -s net_core_helper.ko ] && [ -s dist/blob.bin ] && [ -s dist/stager ] || {
            echo "build completed without expected artifacts" >&2; exit 1;
        }
        ;;
    battery)
        load_config
        run_test "$LABEL" test/matrix/battery.sh
        ;;
    c2)
        load_config
        ensure_armed
        run_test "$LABEL" test/c2_negative_vm.sh
        ;;
    install)
        load_config
        log_run install sudo -n env "TRIGGER_SECRET=${SECRET}" \
            bash "${TREE}/persist/install.sh" "${TREE}/dist"
        ;;
    e2e)
        load_config
        run_test "$LABEL" test/e2e_test.sh
        ;;
    update)
        load_config
        run_test "$LABEL" test/update_e2e.sh
        ;;
    *)
        echo "unknown phase: $PHASE" >&2
        exit 2
        ;;
esac

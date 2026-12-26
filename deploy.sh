#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

venv=/opt/hip-vpls-venv
export PATH="$venv/bin:$PATH"
export SHELL=/bin/bash

install_dependencies() {
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        mininet openvswitch-switch openvswitch-testcontroller \
        iproute2 iputils-ping net-tools ethtool procps psmisc tcpdump \
        ca-certificates python3-venv python3-netifaces
    # Mininet and netifaces come from Debian. Keep pip packages off system Python.
    /usr/bin/python3 -m venv --system-site-packages "$venv"
    "$venv/bin/python" -m pip install --no-cache-dir pycryptodome tinyec
}

case "${1:-}" in
    --install)
        install_dependencies
        exit 0
        ;;
    --docker)
        case "$HIP_VPLS_MODE" in
            threads|processes|kernel) ;;
            *) echo "HIP_VPLS_MODE must be threads, processes or kernel" >&2; exit 2 ;;
        esac
        # Keep the checkout and test keys read-only. The daemons write logs
        # relative to their own router directories.
        cd /lab
        cp -R /src/hipls-mn.py /src/router{1..4} .
        # Docker Desktop supplies the OVS kernel datapath. Start only the
        # userspace daemons, without systemd or attempts to load host modules.
        /usr/share/openvswitch/scripts/ovs-ctl --no-ovs-vswitchd --system-id=random \
            --no-record-hostname --ovsdb-server-priority=0 start
        ovs-vswitchd --pidfile --detach --log-file
        ;;
    ""|--start)
        # Native Debian/Ubuntu installation: sudo bash deploy.sh
        if [[ $# == 0 ]]; then
            install_dependencies
        fi
        service openvswitch-switch start
        ;;
    *)
        echo "Usage: $0 [--install|--start|--docker]" >&2
        exit 2
        ;;
esac

exec python3 -u hipls-mn.py

#!/bin/bash
# Optional privileged collector. Run as administrator from a trusted checkout.
set -euo pipefail
[[ $EUID == 0 && $# -ge 1 && $# -le 2 && $1 =~ ^[a-z_][a-z0-9_-]*$ ]] || {
    echo "Usage: sudo bash packaging/install-metrics.sh MONITOR_GROUP" >&2
    exit 1
}
cd "$(dirname "$0")"
apt_script=../apt_counts.py
[[ -f $apt_script ]] || apt_script=../src/bastion/apt_counts.py
[[ -d /run/systemd/system && -x /usr/bin/python3 && -f $apt_script && -f collect-metrics.py ]] || {
    echo "Setup requires a running systemd host, Python 3 and both collectors." >&2
    exit 1
}
if [[ $# == 2 ]]; then
    [[ $1 == bastion-monitor && $2 =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] || exit 1
    id -u "$2" >/dev/null
    for service in bastion-metrics bastion-updates; do
        # A new host has no unit to query yet.
        if [[ ! -f /etc/systemd/system/$service.service ]]; then
            continue
        fi
        group=$(systemctl show -p Group --value "$service.service")
        if [[ -n $group && $group != "$1" ]]; then
            echo "Existing $service uses group $group. Keep the custom group with the manual installer." >&2
            exit 1
        fi
    done
    groupadd -f "$1"
    if [[ $(id -u "$2") != 0 ]]; then
        usermod -aG "$1" "$2"
    fi
fi
getent group "$1" >/dev/null
install -D -o root -g root -m 0644 collect-metrics.py /usr/local/lib/bastion/collect-metrics.py
cat > /etc/systemd/system/bastion-metrics.service <<UNIT
[Unit]
Description=Bastion aggregate host security metrics
After=fail2ban.service ufw.service

[Service]
Type=oneshot
User=root
Group=$1
ExecStart=/usr/bin/python3 -I /usr/local/lib/bastion/collect-metrics.py
TimeoutStartSec=25
RuntimeDirectory=bastion-metrics
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
UNIT
cat > /etc/systemd/system/bastion-metrics.timer <<'UNIT'
[Unit]
Description=Refresh Bastion aggregate metrics

[Timer]
OnBootSec=15s
OnUnitActiveSec=60s
AccuracySec=3s

[Install]
WantedBy=timers.target
UNIT
install -o root -g root -m 0644 "$apt_script" /usr/local/lib/bastion/apt_counts.py
# A dynamic user with a preserved runtime directory would put it under
# /run/private, which the monitoring group cannot traverse.
echo 'u bastion-updates - "Bastion update counts" /nonexistent /usr/sbin/nologin' | systemd-sysusers -
cat > /etc/systemd/system/bastion-updates.service <<UNIT
[Unit]
Description=Bastion cached update counts

[Service]
Type=oneshot
User=bastion-updates
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
Group=$1
ExecStart=/usr/bin/python3 -I /usr/local/lib/bastion/apt_counts.py --publish
TimeoutStartSec=200
RuntimeDirectory=bastion-updates
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
UMask=0027
ProtectHome=yes
PrivateNetwork=yes
UNIT
cat > /etc/systemd/system/bastion-updates.timer <<'UNIT'
[Unit]
Description=Refresh local APT counts for Bastion

[Timer]
OnBootSec=15s
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now bastion-updates.timer
systemctl enable --now bastion-metrics.timer
systemctl start bastion-metrics.service bastion-updates.service

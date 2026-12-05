#!/usr/bin/env bash
# Installs or upgrades huddle-beacon on a Raspberry Pi (Bookworm, Python 3.11+). Run as root, from the folder that
# tools/provision.py copied over:  sudo bash install.sh huddle_beacon-<version>-py3-none-any.whl [--no-service | --node]
#
#   /opt/huddle-beacon/venv     the code, in its own Python environment
#   /etc/huddle-beacon/         config, certificates and the beacon's key (provision.py fills it)
#   /var/lib/huddle-beacon/     the database
#
# The service is enabled here but only started by provision.py, once the config is in place. --no-service leaves
# systemd alone (and disables a service installed before), for running the beacon by hand. --node installs
# huddle-node instead (beacon/control/): it runs the beacon, the field Wi-Fi and the UWB anchor and checks them.
#
# Offline: the Python packages it needs come as wheels next to install.sh (provision.py builds them for the Pi on the
# PC), and so does chrony (a .deb), so a Pi on the field network, with no internet, installs everything.
#
# Bluetooth (phones over BLE): the service user joins the bluetooth group (to register with BlueZ), and BlueZ gets
# EATT off (Channels = 1: with EATT, clients missed notifications), Experimental on (so it honours the advert
# interval the beacon asks for) and no plugins (Experimental wakes the LE Audio ones, which probe a connecting phone's
# audio services and make it ask to pair). bluetoothd restarts only if its config changed.
set -euo pipefail

PACKAGE=$(realpath "${1:?usage: install.sh <huddle-beacon wheel> [--no-service]}")
case "${2:-}" in
    --no-service) SERVICE=none ;;
    --node) SERVICE=huddle-node ;;
    *) SERVICE=huddle-beacon ;;
esac
HERE=$(dirname "$(realpath "$0")")
APP=/opt/huddle-beacon
CONF=/etc/huddle-beacon
DATA=/var/lib/huddle-beacon
SERVICE_USER=huddle-beacon

python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "huddle-beacon needs Python 3.11 or newer" >&2; exit 1; }

id -u "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin "$SERVICE_USER"
install -d -o root -g "$SERVICE_USER" -m 750 "$CONF"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 750 "$DATA"

[ -x "$APP/venv/bin/python" ] || python3 -m venv "$APP/venv"
# Same version number as before, so force the new code (and its metadata) in first, then add what it needs (nothing
# new needs no internet: a wheel is not built here, which matters on the field network).
"$APP/venv/bin/pip" install --quiet --force-reinstall --no-deps "$PACKAGE"
if [ "$(find "$HERE" -maxdepth 1 -name '*.whl' | wc -l)" -gt 1 ]; then   # the dependencies came along: no internet needed
    "$APP/venv/bin/pip" install --quiet --no-index --find-links "$HERE" "huddle-beacon[ble] @ file://$PACKAGE"
else
    "$APP/venv/bin/pip" install --quiet "huddle-beacon[ble] @ file://$PACKAGE"
fi

# chrony keeps the nodes' clocks in line (huddle-node configures it). It replaces systemd-timesyncd.
if ! dpkg -s chrony >/dev/null 2>&1 && compgen -G "$HERE/chrony_*.deb" >/dev/null; then
    # dpkg, not apt: apt with --no-download refuses local files. chrony needs nothing a Pi lacks (checked with
    # apt-get install --simulate), but it conflicts with systemd-timesyncd, which goes first.
    dpkg --purge systemd-timesyncd >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive dpkg -i "$HERE"/chrony_*.deb
fi

BLUEZ=/etc/bluetooth/main.conf
if [ -f "$BLUEZ" ]; then
    usermod -aG bluetooth "$SERVICE_USER"
    DROPIN=/etc/systemd/system/bluetooth.service.d/huddle.conf
    before=$({ cat "$BLUEZ"; cat "$DROPIN" 2>/dev/null || true; } | md5sum)   # no drop-in yet on a fresh Pi
    sed -i -E 's/^#?Channels = .*/Channels = 1/; s/^#?Experimental = .*/Experimental = true/' "$BLUEZ"
    install -d /etc/systemd/system/bluetooth.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/libexec/bluetooth/bluetoothd --noplugin=*\n' > "$DROPIN"
    if [ "$before" != "$(cat "$BLUEZ" "$DROPIN" | md5sum)" ]; then
        systemctl daemon-reload
        systemctl restart bluetooth
        sleep 2
    fi
    for r in /sys/class/rfkill/rfkill*; do   # a soft-blocked radio can't be powered on; systemd keeps the unblock
        if [ "$(cat "$r/type" 2>/dev/null)" = bluetooth ]; then
            echo 0 > "$r/soft"
        fi
    done
    sleep 1
    bluetoothctl power on >/dev/null || true
fi

for unit in huddle-beacon huddle-node; do   # at most one of them: huddle-node runs the beacon itself
    if [ "$unit" = "$SERVICE" ]; then
        install -m 644 "$HERE/$unit.service" "/etc/systemd/system/$unit.service"
        systemctl daemon-reload
        systemctl enable "$unit.service"
    elif [ -f "/etc/systemd/system/$unit.service" ]; then
        systemctl disable --now "$unit.service"
    fi
done
echo "installed: $("$APP/venv/bin/python" -m beacon --version)"

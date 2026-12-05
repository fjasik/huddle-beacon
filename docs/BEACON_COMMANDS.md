# Beacon commands

Test venue: Atocha (server venue 5). Run on each Pi (`ssh huddle-field-1`, `huddle-wired`, `huddle-field-3`).

## huddle-node (starts at boot)

One service runs everything and checks it every minute: Bluetooth on, field Wi-Fi, the clock (chrony), the beacon, the
UWB anchor (only with `[uwb]` in `/etc/huddle-beacon/beacon.toml`; on or off from the panel), the certificate's expiry.
Code: `beacon/control/`.

```bash
systemctl status huddle-node                     # running?
sudo systemctl restart huddle-node               # after a config change
journalctl -u huddle-node -f                     # its log, with the beacon's lines as "beacon | ..."
curl -s http://127.0.0.1:8500/api/overview       # everything the panel shows, as JSON
chronyc sources                                  # the clock: pi-1 serves time, the others follow it
```

**The panel**, from a phone on the field network: **http://10.42.0.1:8500/** (pi-1, the main node). One card per
node: each part ok or not, signal to pi-1, ping and packet loss, clock offset, power (under-voltage), CPU, records.
Logs per node, actions (restart a part, UWB on/off, restart huddle-node, reboot, shut down), "Set clock from this
phone" and "Download debug bundle" (every node's logs and two hours of stats, .tar.gz). Actions need the PIN
(`data/control-pin.txt` on the PC; the Pis keep only its hash). Five wrong PINs lock actions for a minute.

How it works: each node serves a node API on port `845N` over mutual TLS with its venue certificate. Only pi-1 (or
an operator certificate) may act. pi-1 polls the others every 10 s. The specs: `docs/openapi/` (generated:
`python tools/openapi.py`), or `/oas/spec` on a running panel.

Upgrade the code on a provisioned Pi (keys, certificates and config stay; works with no internet on the Pi, the
dependencies and chrony travel with it): `python tools/provision.py N huddle-field-N --code-only`.
Full provisioning: `python tools/provision.py N <host> --install --node --wifi ap|client ...` (certificates: 182 days).

## BLE mesh beacon by hand

Only with huddle-node stopped (`sudo systemctl stop huddle-node`). Same on every Pi (each `beacon.toml` has its own
name and port).

```bash
sudo setsid nohup sudo -u huddle-beacon /opt/huddle-beacon/venv/bin/python -m beacon run \
  --config /etc/huddle-beacon/beacon.toml > /tmp/beacon.log 2>&1 < /dev/null &
```

After a cold boot the Bluetooth adapter can come up powered off (log: "Failed to register advertisement").
Fix: `sudo bluetoothctl power on`; the beacon retries every 30 s.

Stop: `sudo pkill -f "^/opt/huddle-beacon/venv/bin/python -m beacon"` (anchored: a plain `-f "beacon run"` also
kills the shell that runs it when stop and start share one SSH command). Status: `curl -s http://127.0.0.1:854N/status` (N = Pi number).

## Field network (Wi-Fi without a router)

pi-1 hosts a hidden 5 GHz network "huddle field" (channel 36, WPA2; password in `data/field-wifi.psk`). pi-2 and pi-3
join it. Addresses: beacon N is 10.42.0.N. It comes up at boot; a client falls back to home Wi-Fi when it is out of
range. A phone or laptop that joins gets an address from pi-1 (DHCP) and can SSH to 10.42.0.N.

```bash
sudo /opt/huddle-beacon/venv/bin/python -m beacon wifi --config /etc/huddle-beacon/beacon.toml --trial 600
sudo /opt/huddle-beacon/venv/bin/python -m beacon wifi --confirm     # keep it; otherwise undone after 600 s
```

From the PC (no Wi-Fi): pi-2 has a cable (`ssh huddle-wired`), the others go through it (`ssh huddle-field-1`, `-3`).
Wi-Fi tools: `/usr/sbin/iw` (not on the user's PATH), e.g. `sudo /usr/sbin/iw dev wlan0 link`.

## UWB DL-TDoA anchor

Start the responders first, then pi-1.

```bash
sudo systemctl stop uci-bridge     # it holds /dev/uci0
pkill -f run_fira_dt
UQT=~/UWB-Qorvo-Tools/.venv/bin/run_fira_dt

# pi-2 (A3), responder
tail -f /dev/null | $UQT -p /dev/uci0 -t -1 --role=dt-anchor --mac=00:a3 --role-per-round="[(0, resp)]"

# pi-3 (A4), responder
tail -f /dev/null | $UQT -p /dev/uci0 -t -1 --role=dt-anchor --mac=00:a4 --role-per-round="[(0, resp)]"

# pi-1 (A1), initiator and time reference
tail -f /dev/null | $UQT -p /dev/uci0 -t -1 --role=dt-anchor --mac=00:a1 \
  --role-per-round="[(0, init)]" --dest-per-round="[ (0, [(0xa3,), (0xa4,)]) ]" --is-time-ref
```

`tail -f /dev/null |` keeps stdin open; without it the tool quits in the background. To run it detached:
`setsid nohup bash -c '<line above>' > ~/uwb-logs/anchor.log 2>&1 < /dev/null &`.

## Health check

On pi-1, the share of failed replies per responder (should be a few %):

```bash
awk '/mac address:/{m=$3} /slot in error:/{t[m]++; if($4!=0) e[m]++} END{for(k in t) print k, e[k]+0, "of", t[k]}' \
  $(ls -t ~/uwb-logs/pi-1-* | head -1)
```

If one anchor stays bad after a process restart, power-cycle its Pi (a reboot was not enough on 24 Nov; a cold start fixed it).

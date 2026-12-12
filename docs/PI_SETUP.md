# Setting up nodes (Ansible)

Every node (a Pi 4 or a Pi Zero 2 W) is set up from the PC with Ansible, run in WSL. One command brings a node to
exactly the state the repo describes: code, config, certificates, Wi-Fi, clock, Bluetooth, UWB tools. Run it again
at any time; it only changes what differs. The venue key never leaves the PC and a node's key never leaves the node.

## The kit

| Host | Node | Profile | Field address | Home address | Runs |
|---|---|---|---|---|---|
| `qorvo-pi-1` | 1 | reference | 10.42.0.1 (hosts the Wi-Fi) | 192.168.0.67 (cable) | UWB initiator and time reference, clock server, beacon, BLE, panel that collects every node |
| `qorvo-pi-2`, `-3` | 2, 3 | full | 10.42.0.2, .3 | .68, .69 | UWB responder, beacon, BLE, own status page |
| `huddle-zero-1..3` | 4..6 | light | 10.42.0.4..6 | .167-.169 | UWB responder over USB (FT4222), own status page; no beacon, no Bluetooth |

`huddle-zero-4`, `-5` are spares (nodes 7, 8; .170, .171), outside the kit. Home addresses are fixed by Ansible
(`home_network`), on the cable and on the home Wi-Fi. UWB address = node ID: node N is `00:aN` (the phone
shows `AN:00`). Ports: 844N peers, 845N node API, 854N status page, 864N phones; the panel is on 8500.

## Files

| Path | What |
|---|---|
| `ansible/inventory/pis.yml`, `zeros.yml` | the hosts and their node IDs |
| `ansible/inventory/group_vars/huddle.yml` | what the kit shares: venue, Wi-Fi band and channel, UWB on or off |
| `ansible/site.yml` | the play; roles in `ansible/roles/` |
| `ansible/ssh_config` | how to reach each node (the field network goes through pi-1's cable) |
| `data/field-wifi.psk`, `data/control-pin.*`, `data/venues/5/` | secrets, never committed |
| `data/wheels-uqt/` | Qorvo's tools as wheels for the Zeros (below) |

Each node's `beacon.toml` comes from `beacon config render`: Ansible gives only the node's own settings (profile, ID,
kit), and the file shows every other default commented out. The node checks it (`beacon config check`) before it is
written.

## Once, on the PC

In WSL (Ubuntu):

```bash
python3 -m venv ~/.venvs/huddle-ansible
~/.venvs/huddle-ansible/bin/pip install ansible-core ansible-lint -e /mnt/c/Users/Pingwin/code/huddle/huddle/huddle-beacon
install -m 600 /mnt/c/Users/Pingwin/.ssh/id_rsa ~/.ssh/huddle_id_rsa
```

In Windows: `.venv\Scripts\python tools\pin.py` (the panel PIN and its hash).

Qorvo's tools for the Zeros, built with UQT's own venv (UQT needs Python below 3.12):

```powershell
cd ..\..\qm35\qm35-sdk\Samples\Python\UWB-Qorvo-Tools
.venv\Scripts\python -m pip wheel --no-deps -w ..\..\..\..\huddle\huddle-beacon\data\wheels-uqt lib\uwb-uci lib\uqt-utils .
..\..\..\..\huddle\huddle-beacon\.venv\Scripts\python -m pip download --only-binary=:all: --platform manylinux2014_aarch64 `
  --python-version 3.11 -d ..\..\..\..\huddle\huddle-beacon\data\wheels-uqt pyserial colorama toml pycparser pyftdi pyft4222==0.1.2
```

## Run it

From WSL, in `huddle-beacon/ansible/` (`./play` is `ansible-playbook` with this folder's config):

```bash
./play render.yml                                   # every node's files into data/rendered/<host>/, no SSH
./play site.yml --limit qorvo-pi-3 --check --diff   # what would change, nothing is changed
./play site.yml --limit qorvo-pi-3                  # do it
./play site.yml -e reissue=true                     # also renew every certificate (182 days)
./play lint                                         # ansible-lint
```

The code deployed is the last commit (`git archive HEAD`); uncommitted changes stay behind. Nodes download
nothing: the wheels and chrony's .deb travel from the PC, so a node on the field network (no internet) installs too.

Order for a kit-wide change (a new band, say): the clients first, pi-1 last.

How a run ends: anything that can cut Ansible's connection (a new address, the field profile, starting huddle-node,
which moves a node onto the field network) waits for the last step on each node, which hands it to a 5 s timer once
Ansible is done with the node. huddle-node restarts at the end of every run, so it always runs what was just
installed. Then pi-1 waits, up to 5 minutes, for each node's API to answer at `10.42.0.N`: a run that ends green
means the node is on the field network with huddle-node up.

## A new Pi Zero

1. Raspberry Pi Imager: Raspberry Pi OS Lite (64-bit), the Legacy Bookworm image (Python 3.11, like the Pi 4s).
   Settings: hostname `huddle-zero-N`, user `pingwin` (the `light` group's `ansible_user`), SSH with the public key
   of `id_rsa`, Wi-Fi `vodafoneE4BE`, country ES. Write the name on the Zero and its card.
2. Its first address comes from the router: find it by name (`ping huddle-zero-N.local`).
3. The board: a micro-USB to USB-C data cable from the Zero's USB port (the middle one, not PWR) to the board.
   `ssh pingwin@<address> lsusb` should show `0403:601c` (FT4222). If not: add `dtoverlay=dwc2,dr_mode=host` to
   `/boot/firmware/config.txt` and reboot.
4. `./play site.yml --limit huddle-zero-N -e ansible_host=<address>`. The first run takes about 20 minutes (the
   Zero builds its Python environment slowly). It ends with the Zero on the field network. Then, on the Zero
   (`ssh huddle-field-N` from Windows): `~/UWB-Qorvo-Tools/.venv/bin/get_device_info -p ftdi://FT4222` must answer.
5. From then on the inventory reaches it at `10.42.0.N` through pi-1: no `-e ansible_host`. Off the field network
   (pi-1 off), pass its home address instead: `-e ansible_host=192.168.0.16N`.
6. A node new to the inventory: run `./play site.yml --limit qorvo-pi-1` too, so the panel collects it.

A Zero's Wi-Fi is weak (its antenna is tiny). Wi-Fi power saving is off on every node, because with it on a Zero's
link stalled for minutes. Still, place the Zeros within good range of pi-1.

## If something goes wrong

- **A run failed:** fix the cause and run it again; the next run picks up where it stopped (it installs again if the
  install never finished, and restarts huddle-node). If the failed run had changed a network setting (an address, the
  field network), also reboot the node (`sudo reboot`): NetworkManager applies its saved profiles at boot.
- **A node can't be reached:** the field network is reached only through pi-1's cable (`ssh -F ssh_config huddle-wired`).
- **`config: ...` when writing beacon.toml:** the node refused the config; the message names the setting.
- **Peers never connect:** check both clocks (`chronyc tracking`): certificates are valid only from their issue time.
- **Phones refuse a beacon:** the phone's venue key (from the server) must be this venue's `venue.pub`. On the
  server: `npm run set-venue-key -- <venue id> <path to venue.pub>`.
- **Revoke a node:** `tools/venue_ca.py revoke N --node <a beacon's URL>`. Its key stays revoked: to reuse the node,
  delete `/etc/huddle-beacon/beacon.key` on it and run the play again.

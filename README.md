# flipper-netscan

Created by: Brad Arrowood  
Created: 2026.12.29  
Last updated: 2026.12.30  
Version: 0.8.2

**Network Device Scanner** is a network scanner for Flipper OS, the system that runs on the Flipper One, in the spirit of Angry IP Scanner. It sweeps a /24, lists what is up, names each device where it can, shows details and open ports for any one of them, and pings one device or a saved list of them.

It appears in the Apps list as **Network Device Scanner**; the file is `netscan.fap.py`. It is a single Python script that runs under the Flipper OS Python Runtime. Nothing needs installing with apt and nothing needs sudo.

> **Status:** developed and tested against Flipper OS in an emulator. Several features depend on a real network segment and have not been seen working on a Flipper One yet. See [Not yet verified on real hardware](#not-yet-verified-on-real-hardware).

## Screenshots

Taken from the Flipper OS emulator's remote view.

| | |
|---|---|
| ![Apps list](screenshots/apps-list.png) In the Apps list | ![Start screen](screenshots/devices-start.png) Before a scan |
| ![Scan results](screenshots/devices-scanned.png) After a scan | ![Details](screenshots/details.png) Details, with open ports |
| ![Network menu](screenshots/network-menu.png) Choosing the network | ![Subnet editor](screenshots/subnet-editor.png) Manual subnet editor |

## Files

| File | What it is |
|---|---|
| `netscan.fap.py` | The app. This is the only file the device needs. |
| `netscan.oui.txt` | Optional manufacturer table, not kept in this repository. You build it with one command. See [Vendor names](#vendor-names). |
| `CHANGELOG.md` | What changed in each version. |
| `screenshots/` | The images used on this page. |
| `LICENSE` | MIT. |

On the device, keep `netscan.fap.py` and `netscan.oui.txt` in the same folder. The app looks for the table beside itself first.

## Install

1. Install **Python Runtime** from the App Manager, if it is not installed already.
2. Copy `netscan.fap.py` into `~/Apps/Network/` on the device.
3. Open **Apps > Network > Network Device Scanner** on the panel.

## The screens

### Devices (the main screen)

The first row is the subnet, with where it comes from on the right: `auto`, `manual`, or the name of an adapter. Devices appear under it after a scan.

| Key | On the subnet row | On a device |
|---|---|---|
| Close (X) | Close the app | Close the app |
| Second key | **Network**: choose what to scan | **Details**: open that device |
| Fourth key | **Tip**: show a usage hint | **Ping**: ping (see "Ping" below) |
| Scan / Stop (check) | Start or stop a scan | Start or stop a scan |
| Enter | Choose what to scan | Add the device to the saved list, or remove it |
| Right arrow | | Open Details |

What the right-hand side of a device row means:

| Shown | Meaning |
|---|---|
| a name | The device's name |
| `4 ms` | It answered ping in that time and has no name |
| `no ping` | It is up but ignores ping (see "How devices are found") |
| `no reply` | A saved device the last scan did not see |

### Network

Chooses which network to scan. The row in use is tagged `in use`.

| Row | Scans |
|---|---|
| Auto | The first connected adapter, wired before Wi-Fi: `eth0`, then `eth1`, then `wlan0`, then anything else. The row names the one it picked. This is the default. |
| An adapter, such as `eth0`, `eth1` or `wlan0` | The network on that adapter, whatever it is at the time |
| Manual | A subnet you type in |

Only adapters that have a network are listed, each with its subnet. One added over USB appears by itself once it has an address. Wireless adapters are tagged `Wi-Fi`. The adapter in use stays listed even if it loses its network, and then reads `no address`, `no link` or `not present`.

| Key | Does |
|---|---|
| Up / Down | Move between rows |
| Enter or Use | Scan that network |
| Enter or Edit, on Manual | Open the subnet editor |
| Back | Leave without changing anything |

Choosing an adapter only decides which subnet is scanned. If two adapters are on networks that use the same subnet numbers, the system's routing decides which one the scan goes out of.

### Subnet

Reached from Network, under Manual. The scan covers a /24, shown as `_ 1 0 . _ _ 0 . _ _ 1 . 0`.

| Key | Does |
|---|---|
| Left / Right | Move between digits. The current digit is in `[[ ]]`. |
| Up / Down | Change the digit |
| Enter or Save | Use this subnet |
| Auto | Go back to Auto. The subnet you typed is remembered for next time. |
| Cancel or Back | Return to Network without changing anything |

An octet cannot go above 255, and a leading zero shows as `_`.

### Details

| Row | Meaning |
|---|---|
| Name | Full name, if one was found |
| MAC | Hardware address. Only available for devices on the same network segment. |
| Vendor | Manufacturer, if `netscan.oui.txt` is present |
| MAC type | `private/random` when the device is using a made-up address, as phones do |
| Ping | Round-trip time, or `no reply` |
| TTL | The reply's TTL, with a rough guess at the system: 64 Linux or Mac, 128 Windows, 255 network gear |
| Open ports | See below |

| Key | Does |
|---|---|
| Back | Return to where you came from |
| Save / Unsave | Add or remove the device from the saved list |
| Again | Refresh the top of the page: name, MAC, ping, TTL |
| Ports / Stop | Start a fresh port check, or stop the one running |

**Open ports.** Every TCP port from 1 to 65535 is checked. The most likely ones go first, so they appear within about a second, then the rest follow in order. The list is always in numeric order, one port per row. Up and Down scroll.

| Status | Meaning |
|---|---|
| `checked to 8200` | Running. Any port below that number that is not listed is closed. |
| `stopped at 8200` | You stopped it there. Ports above that number were not checked. |
| `5 found` or `none` | Finished |

A check that finished, or that you stopped, is kept until the app closes and shown again when you reopen that device. A check you walked away from while it was running is discarded and starts over next time.

**What each port is.** The app connects to each open port and shows what the service says about itself:

| Shown | Meaning |
|---|---|
| `ssh OpenSSH_9.2p1` | The service announced itself |
| `http nginx/1.22.1` | A web server, by its own name |
| `http My Dashboard` | A web server with no name, so the page title is shown |
| `https ...` | The same, over TLS |
| `tls` | Speaks TLS but is not a web server |
| `dns?` | It said nothing. The name is assumed from the port number. |
| blank | It said nothing, and no guess is made |

A question mark always means "assumed from the number". Only eleven very standard ports ever get one: ftp, ssh, telnet, smtp, dns, http, pop3, imap, https, smb and rdp.

### Ping

Round-trip times and loss for one device, updated every second.

- **Nothing on the saved list:** Ping pings the highlighted device only.
- **One or more devices saved:** Ping uses the saved list, wherever the cursor is.

| Key | Does |
|---|---|
| Back | Return to Devices |
| Details | Open Details for this device. Ping keeps running underneath. |
| Host | Switch to the next saved device. Shown only when there is more than one. |
| Stop / Start | Pause or resume. The figures carry on from where they were. |

Switching to another device resets the figures.

## The saved list

Press **Enter** on a device to save it, and Enter again to remove it. You can also use Save on the Details page. Saved devices are tagged `saved`, and are remembered between launches.

The point of the list is switching: with two or more devices saved, Ping starts at the lowest IP on the list and its Host key steps through the rest in IP order, regardless of the order you saved them in.

## How devices are found

1. **Ping.** An echo is sent to all 254 addresses, twice. The second pass is there because a device that has to be looked up on the network first often misses the first echo.
2. **ARP.** A device cannot be pinged until it has answered an ARP request, and it answers ARP whatever its firewall does with ping. So after the sweep, the system's ARP table is read, and anything in it that did not answer ping is listed with `no ping`. This is how Windows PCs with the default firewall show up.

Step 2 only works for the network the device is directly attached to. Scanning a subnet on the far side of a router finds only devices that answer ping.

## How devices are named

In order, stopping at the first that works:

1. **Reverse DNS**, from the network's own DNS server.
2. **mDNS**, asked of the device directly. Apple devices, printers and most Linux systems answer.
3. **NetBIOS**, asked of the device directly. Windows and Samba answer.

## Vendor names

The manufacturer comes from the first three bytes of the MAC, matched against the IEEE's public registry. The registry has about 40,000 entries, so it lives in its own file instead of inside the app.

To build or refresh `netscan.oui.txt`, run the app from a shell with `--update-oui`. This works on the device over SSH, or on any computer with Python 3:

```
python3 netscan.fap.py --update-oui
```

That downloads the registry and writes `netscan.oui.txt` beside the script. If the download is refused, fetch the file in a browser and convert it:

```
python3 netscan.fap.py --update-oui oui.csv
```

The registry is at `https://standards-oui.ieee.org/oui/oui.csv`.

The file is plain text, one manufacturer per line: six hex digits, a tab, the name. Lines starting with `#` are ignored. You can add or correct entries by hand, and anyone can rebuild it without waiting for an app update.

Without the file the app works normally and simply shows no Vendor row.

## Where things are kept

| What | Where |
|---|---|
| Saved list, network choice and manual subnet | `~/.config/netscan/state.json` |
| Manufacturer table | Beside the app, or `~/.config/netscan/netscan.oui.txt` |
| Port check results | In memory only, until the app closes |

`/home` is shared by every Flipper OS profile, so the saved list is the same in all of them.

## Things to know

- **Use it on networks you are allowed to scan.** A sweep and a port check are both visible to the network's owner. Each open port also receives one web request with the user agent `netscan`, which appears in that service's access log.
- **A full port check can take a few minutes** on a device that silently drops connections instead of refusing them. The likely ports still show in the first second, and you can stop at any point.
- **Some services stay blank** in the port list because they wait for the client to speak first in their own protocol. DNS, SMB, RDP and MQTT are examples.
- **A device that has just left the network** can stay listed as `no ping` for a few seconds, until the system finishes re-checking its ARP entry.

## Not yet verified on real hardware

The app was developed against Flipper OS running in an emulator. The emulator hides the local network segment, so these parts are written and tested against stand-ins but have not been seen working on a Flipper One:

- Finding devices that ignore ping (the ARP step)
- mDNS and NetBIOS names from real devices
- MAC addresses and vendor names for devices other than the emulator's own
- TTL values (the emulator reports its own)
- Port check speed over a real network
- The Network list with more than one adapter connected

## Credits

The echo code follows the approach of the stock Ping app in Flipper Devices' [flipctl-apps](https://github.com/flipperdevices/flipctl-apps) repository (MIT): an unprivileged ICMP socket, with no ping binary and no sudo. Vendor names come from the IEEE's public registry.

## How it was built

This app was written with AI assistance. The code was reviewed by a human who has been programming in Python for years, and it has been tested in emulation until the Flipper One, the device it is meant for, is released. Fixes that come out of testing on the real device will be recorded in [CHANGELOG.md](CHANGELOG.md).

This project is not affiliated with Flipper Devices.

## License

MIT. See [LICENSE](LICENSE). You are free to use, change and share it; the license asks that the copyright notice stays with it.

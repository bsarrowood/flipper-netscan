# Changelog

Dates are YYYY.MM.DD. Versions before 1.0 were developed against Flipper OS in an emulator.

## 0.8.2 (2026.12.30)
- Display name changed from "Net Scan" to "Network Device Scanner". File names unchanged.
- License and copyright lines added to the script.

## 0.8.1 (2026.12.29)
- Auto now picks the first connected adapter, wired before Wi-Fi, and names it.
- The Network list shows only adapters that have a network, plus the one in use.
- Tip reworded to say that Ping starts at the lowest saved IP.

## 0.8.0 (2026.12.29)
- New Network menu: scan the Auto network, a chosen adapter's network, or a manual subnet.
- The subnet editor moved under Network, on the Manual row.

## 0.7.0 (2026.12.29)
- Devices that ignore ping are found from the ARP table and listed as "no ping".
- Names fall back to mDNS and then NetBIOS when reverse DNS has nothing.
- Vendor row in Details, from an optional `netscan.oui.txt` built with `--update-oui`.
- Tip page, reached from the subnet row.
- App icon.

## 0.6.0 (2026.12.29)
- Each open port is asked what it is: banner, then HTTP, then TLS.
- Port names taken from a product list or `/etc/services` were removed.
- A name assumed from the port number is shown with a question mark.

## 0.5.0 (2026.12.29)
- Port results are kept per device for the session.
- Separate Again (top of page) and Ports / Stop keys in Details.
- A stopped check shows "stopped at N" and counts as that device's result.

## 0.4.1 (2026.12.29)
- Open ports listed one per row, always in numeric order.
- Progress shown as "checked to N".

## 0.4.0 (2026.12.29)
- The port check covers every TCP port, 1 to 65535, likely ports first.
- Self-connections are discarded when a device checks its own address.

## 0.3.1 (2026.12.29)
- Fixed the Stop key not reverting to Scan when a sweep finished or was stopped.

## 0.3.0 (2026.12.29)
- Soft keys change with what is highlighted.
- Ping targets the highlighted device, or the saved list when there is one.
- Details can be opened from Ping without interrupting it.
- Subnet editor line no longer shifts as the cursor moves.

## 0.2.0 (2026.12.29)
- Details view: name, MAC, ping, TTL and open ports.
- Subnet editor layout fixed and its hints reworded.

## 0.1.0 (2026.12.29)
- First version: /24 ping sweep, reverse DNS names, saved list, ping, subnet editor.

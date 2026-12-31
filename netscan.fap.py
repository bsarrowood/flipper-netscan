#!/usr/bin/env python3
# /// flipctl
# name = "Network Device Scanner"
# version = "0.8.2"
# icon = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAA4AAAAOCAYAAAAfSC3RAAAAT0lEQVR42rWSQQ7AIAzDSNX/fzncq9Yb08jRNJKByvZqUqHqQKw56gpvipiEM1MxQHO83y+qPlRWgqKBfVeNouJGr2UBn43syqsi07Dkj9m99xUclQTS0QAAAABJRU5ErkJggg=="
# status = true
# ///
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brad Arrowood
# https://github.com/bsarrowood/flipper-netscan
"""Network Device Scanner: a ping sweep of a /24, with names, details, and a pinger.

Created by: Brad Arrowood

Six views in the one window:

  Devices   a menu. Row 0 is the subnet being scanned; the rest are the hosts that
            are up, plus any device on the saved list that is not. OK on a host puts
            it on the list or takes it off. The second soft key is Network on row 0
            and Details on a host; the fourth is Tip on row 0 and Ping on a host.
  Network   which network to scan: the first connected adapter (Auto), the one
            on a particular adapter, or a subnet typed in by hand.
  Tip       a few lines on what the saved list is for.
  Details   one device: name, MAC, vendor, round trip, TTL, and every open TCP port,
            1 to 65535. Reached from Devices or from Ping, and goes back to
            whichever. A port check that finished or was stopped is kept for the
            session and shown again next time; one that was walked away from starts
            over. Each open port is asked what it is, and the row shows what it said.
  Subnet    the three editable octets of the /24, changed a digit at a time.
            Reached from Network, under Manual.
  Ping      the stock Ping app's screen. With devices on the list it cycles through
            them; with none it pings the one host that was highlighted.

A soft key that would do nothing has no label. The runtime gives a script five
strings for the soft bar and no way to draw one dimmed, so an empty slot is how a
key is shown as unavailable, which is what flipctl's own screens do.

How a host is found. The echoes are sent the way the stock Ping app sends them:
Linux gives an unprivileged process ICMP datagram sockets, so there is no ping
binary to call, nothing to install and no sudo. The sweep uses one socket for all
254 hosts and tells replies apart by sequence number, which is set to the host's
last octet. A host that ignores ping still has to answer ARP before the echo can be
sent to it at all, so after the sweep the kernel's neighbour table is read and
anything in it that did not answer is listed as up with "no ping".

How a host is named. Reverse DNS first. A network whose resolver knows nothing
about its hosts is the common case away from home, so a host with no PTR record is
then asked directly: mDNS, which Apple devices, printers and most Linux answer, and
NetBIOS, which Windows and Samba answer.

Who made it. A MAC's first three bytes name the manufacturer, from the IEEE's
public registry. That table is far too big to carry in here, so it lives beside
this file as netscan.oui.txt and Details shows a Vendor row when it is present.
Run from a shell, this same file builds it:

    python3 netscan.fap.py --update-oui            download the registry and convert it
    python3 netscan.fap.py --update-oui oui.csv    convert a copy already downloaded

The echo code follows the approach of the stock Ping app in Flipper Devices'
flipctl-apps repository (MIT), which is where the unprivileged ICMP socket and the
checksum routine come from.

The saved list and a manual subnet live in ~/.config/netscan/state.json. /home is
shared by every Flipper OS profile, so the list follows you between them.
"""

import asyncio
import errno
import fcntl
import json
import os
import pathlib
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import time

try:
    import flipctl
except ImportError:
    # Not under the runtime. That is how --update-oui is run, from a shell on the
    # device or on any computer with Python, and it draws nothing.
    flipctl = None

STATE_FILE = pathlib.Path.home() / ".config/netscan/state.json"

ECHO_REQUEST = 8
ECHO_REPLY = 0

# The sweep. Two passes, because a host that has to be ARPed for first often drops
# the echo that triggered the ARP and answers the second one.
SEND_GAP = 0.004  # seconds between hosts; 254 of them is about a second a pass
PASSES = 2
SETTLE = 1.0  # how long to keep listening after a pass
NAME_TIMEOUT = 3.0
NAME_WORKERS = 16

# The pinger: one probe a second, given up on after a second. Same as the stock app.
PERIOD = 1.0

# A menu row is the label, a tag, and a status at the right edge. This is what is
# left for the status once the margins and the scrollbar are taken off; it is an
# estimate, so a name that still collides with its IP means this wants lowering.
ROW_SPARE = 28

# Details checks every TCP port, 1 to 65535. These go first, in one batch, so the
# ports most likely to be open are on screen about a second after the view opens
# and the long tail fills in behind them. This is an order to look in and nothing
# more: no port is named from being on it.
FIRST_PORTS = (
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515,
    548, 554, 587, 631, 636, 873, 993, 995, 1433, 1883, 1900, 2049, 2375, 3000, 3306,
    3389, 5000, 5001, 5060, 5201, 5353, 5357, 5432, 5900, 6379, 7000, 8000, 8006, 8008,
    8080, 8081, 8123, 8443, 8883, 8899, 9000, 9090, 9100, 19999, 32400, 49152, 62078,
)
# What a port is, the row gets from the port itself: it is connected to and what it
# says is shown. Only when it says nothing, and only for these few whose number is a
# near-universal convention, is the conventional name shown instead, with a question
# mark, because it is an assumption about that device and not something it told us.
ASSUMED = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3389: "rdp",
}
# Identifying a port: how long to wait for it to speak first, for an answer to a
# request, and for the whole conversation. Three at a time, so the port check's own
# threads are never waiting behind them.
BANNER_WAIT = 0.8
REPLY_WAIT = 1.5
IDENTIFY_LIMIT = 8.0
IDENTIFY_AT_ONCE = 3
# About this many characters of description fit to the right of a port number.
WHAT_CHARS = 24

# The manufacturer table: where it comes from, and what it is called here. It is
# looked for beside this file first, so the two travel together, then with the
# app's other data.
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_FILE = "netscan.oui.txt"

# Asking a host its own name, over mDNS and NetBIOS: how long each gets to answer.
ASK_NAME_WAIT = 0.6
# How many connects are out at once. Each is a file descriptor here, and under an
# emulator each is one in the emulator too, so this stays well under the usual 1024.
PORT_BATCH = 200
COMMON_TIMEOUT = 1.0  # the first batch, where a slow answer is worth waiting for
SWEEP_TIMEOUT = 0.5  # every batch after it; a host that drops packets costs this each

# Linux's number for the option that hands the TTL of a received packet to recvmsg.
# Python's socket module names IP_TTL and not this one, so it is spelled out.
IP_RECVTTL = getattr(socket, "IP_RECVTTL", 12)


# ── Small pure helpers ───────────────────────────────────────────────────────


def checksum(packet: bytes) -> int:
    """RFC 792's ones-complement sum. The kernel fills it in on this kind of socket,
    but a packet that carries its own is right either way."""
    if len(packet) % 2:
        packet += b"\0"
    total = sum(struct.unpack(f"!{len(packet) // 2}H", packet))
    total = (total & 0xFFFF) + (total >> 16)
    return ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF


def echo(seq: int) -> bytes:
    """One echo request. The identifier is left zero: the kernel overwrites it and
    uses it to hand replies back to this socket, so the sequence is ours to match on."""
    body = b"flipctl-netscan"
    head = struct.pack("!BBHHH", ECHO_REQUEST, 0, 0, 0, seq)
    return struct.pack("!BBHHH", ECHO_REQUEST, 0, checksum(head + body), 0, seq) + body


def icmp_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    sock.setblocking(False)
    return sock


def local_ip() -> str | None:
    """This device's own address on the network it routes out of.

    Connecting a UDP socket sends nothing; it only makes the kernel pick the source
    address it would use, which is the address on the default route's interface. With
    no default route that fails, and the first global address `ip` lists is used.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
    except OSError:
        pass
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        fields = line.split()
        if "inet" in fields:
            return fields[fields.index("inet") + 1].split("/")[0]
    return None


def adapter_ip(name: str) -> str:
    """The IPv4 address on one network adapter, or nothing if it has none.

    Asked of the kernel directly (the SIOCGIFADDR ioctl), which needs no `ip`
    command and no parsing of its output.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            reply = fcntl.ioctl(sock, 0x8915, struct.pack("256s", name.encode()[:15]))
        return socket.inet_ntoa(reply[20:24])
    except OSError:
        return ""


def adapters() -> list[dict]:
    """The device's network adapters, wired first, then wireless, then the rest.

    Each is {"name", "ip", "wifi", "link"}. Everything the kernel has is returned
    but loopback, so an adapter added over USB is found without being named here.
    The order is also the order Auto prefers them in.
    """
    try:
        names = [n for n in os.listdir("/sys/class/net") if n != "lo"]
    except OSError:
        return []
    found = []
    for name in names:
        base = pathlib.Path("/sys/class/net") / name
        try:
            state = (base / "operstate").read_text().strip()
        except OSError:
            state = "unknown"
        found.append({
            "name": name,
            "ip": adapter_ip(name),
            "wifi": (base / "wireless").is_dir() or (base / "phy80211").exists(),
            # "unknown" is what a virtual or USB link reports while working fine.
            "link": state != "down",
        })
    order = lambda a: (0 if a["name"].startswith(("eth", "en")) else 1 if a["wifi"] else 2, a["name"])
    return sorted(found, key=order)


def ip_key(ip: str) -> tuple:
    """Sort key, so .9 comes before .10."""
    return tuple(int(part) for part in ip.split("."))


def fit(text: str, width: float) -> str:
    """`text`, cut to `width` pixels in the panel's font, with `..` where it was cut."""
    if flipctl.text_width(text) <= width:
        return text
    while text and flipctl.text_width(text + "..") > width:
        text = text[:-1]
    return text + ".."


# ── The subnet editor's arithmetic ───────────────────────────────────────────
#
# An octet is kept as a number, never as three characters. That is what makes the
# leading blanks come out right without any special cases: 2 with its hundreds raised
# is 102 and shows as "102", and 102 with its hundreds lowered is 2 and shows as "__2".


def bump(value: int, place: int, step: int) -> int:
    """`value` (0..255) with one of its digits moved by `step`, still 0..255.

    `place` is 0 for hundreds, 1 for tens, 2 for ones. Each digit wraps within what
    is valid for it given the digits to its left: hundreds 0..2, tens 0..5 under a
    hundreds of 2, ones 0..5 under 25x. Raising a digit can still push the digits to
    its right past the limit (199 with hundreds raised is 299), and that clamps to 255.
    """
    hundreds, tens, ones = value // 100, value // 10 % 10, value % 10
    if place == 0:
        hundreds = (hundreds + step) % 3
    elif place == 1:
        tens = (tens + step) % (6 if hundreds == 2 else 10)
    else:
        ones = (ones + step) % (6 if (hundreds, tens) == (2, 5) else 10)
    return min(255, hundreds * 100 + tens * 10 + ones)


def render(octets: list[int], cursor: int) -> str:
    """The editor's line: ` _  1  0 . _  4  0 . _  _  1 . 0`, the cursor's digit
    in double brackets.

    Every digit sits in a cell with a space either side. The cursor's cell has two
    brackets either side instead, and the reason for two is the row font's own
    measurements, taken off the panel: a space advances 6px and a bracket 3px. So
    `[[4]]` is exactly as wide as ` 4 ` and nothing on the line moves when the cursor
    does. One bracket a side would be 6px narrower and pull the rest of the line left.

    `flipctl.text_width` is no help here: it measures the title face, and a row is
    drawn in another (space 6, digits 7 but for a 5px `1`, dot 2).
    """
    cells = []
    for n, value in enumerate(octets):
        for place, char in enumerate(str(value).rjust(3, "_")):
            cells.append(f"[[{char}]]" if n * 3 + place == cursor else f" {char} ")
        cells.append(".")
    return "".join(cells) + " 0"


def problem(octets: list[int]) -> str:
    """Why this is not a network worth scanning, or nothing if it is.

    The digits cannot go past 255, so what is left to refuse is a first octet that is
    not a unicast network at all: 0, loopback, and multicast and above.
    """
    first = octets[0]
    if first == 0:
        return "First octet cannot be 0"
    if first == 127:
        return "127 is loopback"
    if first >= 224:
        return "First octet must be under 224"
    return ""


# ── Hosts that do not answer ping ────────────────────────────────────────────


def neighbours(prefix: str, table: str | None = None) -> dict[str, str]:
    """The hosts in `prefix` the kernel has a MAC for, as ip -> MAC.

    An echo cannot be sent to a host on this link until it has answered ARP, and a
    host answers ARP whatever its firewall thinks of ping. So after a sweep has
    tried every address, this table holds every host that is there, including the
    ones that stayed silent.

    Only complete entries count (flag 0x2). An address nobody answered for is in the
    table too, as an incomplete entry with a MAC of zeros. One caveat that cannot be
    read off the table: a host that left in the last few seconds keeps its complete
    entry until the kernel has finished re-checking it.

    `table` is the text to read in place of /proc/net/arp, for tests.
    """
    if table is None:
        try:
            table = pathlib.Path("/proc/net/arp").read_text()
        except OSError:
            return {}
    found = {}
    for line in table.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or not fields[0].startswith(prefix + "."):
            continue
        try:
            complete = int(fields[2], 16) & 0x2
        except ValueError:
            continue
        if complete and fields[3] != "00:00:00:00:00:00":
            found[fields[0]] = fields[3]
    return found


# ── Asking a host its own name ───────────────────────────────────────────────
#
# Both of these are one UDP packet to the host and one back, built and read by hand
# so that nothing has to be installed. `port` is only ever changed by tests.


def dns_name_at(data: bytes, at: int) -> str:
    """The name that starts at `at` in a DNS message, following compression: a
    length byte with its top two bits set is a pointer to where the rest is."""
    labels, hops = [], 0
    while at < len(data) and hops < 20:
        length = data[at]
        if length == 0:
            break
        if length & 0xC0 == 0xC0:
            if at + 1 >= len(data):
                break
            at = ((length & 0x3F) << 8) | data[at + 1]
            hops += 1
            continue
        labels.append(data[at + 1 : at + 1 + length].decode("utf-8", "replace"))
        at += 1 + length
    return ".".join(labels)


def dns_skip_name(data: bytes, at: int) -> int:
    """Where the field after the name at `at` begins."""
    while at < len(data):
        length = data[at]
        if length == 0:
            return at + 1
        if length & 0xC0 == 0xC0:
            return at + 2
        at += 1 + length
    return at


def mdns_name(ip: str, port: int = 5353, wait: float = ASK_NAME_WAIT) -> str:
    """The host's own mDNS name, without the `.local`, or nothing.

    A reverse lookup (a PTR query for d.c.b.a.in-addr.arpa) sent straight to the
    host's mDNS port instead of to the multicast group. A responder answers a query
    addressed to it directly, and asking each host in turn needs no group to join.
    """
    question = b"".join(bytes([len(part)]) + part.encode() for part in reversed(ip.split(".")))
    question += b"\x07in-addr\x04arpa\x00"
    packet = struct.pack("!HHHHHH", 0x4E53, 0, 1, 0, 0, 0) + question + struct.pack("!HH", 12, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(wait)
            sock.sendto(packet, (ip, port))
            data, _ = sock.recvfrom(1500)
    except OSError:
        return ""
    if len(data) < 12:
        return ""
    _, _, questions, answers, _, _ = struct.unpack("!HHHHHH", data[:12])
    at = 12
    for _ in range(questions):
        at = dns_skip_name(data, at) + 4
    for _ in range(answers):
        at = dns_skip_name(data, at)
        if at + 10 > len(data):
            break
        kind, _, _, length = struct.unpack("!HHIH", data[at : at + 10])
        at += 10
        if kind == 12:  # PTR
            name = dns_name_at(data, at)
            return name[: -len(".local")] if name.lower().endswith(".local") else name
        at += length
    return ""


def netbios_name(ip: str, port: int = 137, wait: float = ASK_NAME_WAIT) -> str:
    """The host's NetBIOS computer name, or nothing.

    A node status request: "tell me every name you have registered". The reply is a
    table of 18-byte rows, each a 15-character name, a type byte and two flag bytes.
    The computer's own name is the unique (not group) one of type 0x00.
    """
    packet = struct.pack("!HHHHHH", 0x4E53, 0, 1, 0, 0, 0)
    packet += b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack("!HH", 0x21, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(wait)
            sock.sendto(packet, (ip, port))
            data, _ = sock.recvfrom(1500)
    except OSError:
        return ""
    # Header 12, the echoed name 34, then type, class, TTL and length: 10. The
    # count of names is the byte after that.
    if len(data) < 57:
        return ""
    fallback = ""
    for n in range(data[56]):
        row = data[57 + 18 * n : 75 + 18 * n]
        if len(row) < 18:
            break
        name = row[:15].decode("ascii", "replace").strip()
        group = row[16] & 0x80
        if not name or group or not all(" " <= c <= "~" for c in name):
            continue
        if row[15] == 0x00:
            return name
        if row[15] == 0x20 and not fallback:
            fallback = name
    return fallback


def asked_name(ip: str) -> str:
    """What the host calls itself, for one whose address the resolver has no name for."""
    return mdns_name(ip) or netbios_name(ip)


# ── Who made it ──────────────────────────────────────────────────────────────

_vendors: dict[str, str] | None = None


def oui_paths() -> list[pathlib.Path]:
    """Where the manufacturer table is looked for, best first."""
    return [
        pathlib.Path(__file__).resolve().with_name(OUI_FILE),
        STATE_FILE.with_name(OUI_FILE),
    ]


def vendor_of(mac: str) -> str:
    """The manufacturer a MAC's first three bytes are registered to, or nothing.
    The table is read once, the first time it is wanted. No table, no answer."""
    global _vendors
    if _vendors is None:
        _vendors = {}
        for path in oui_paths():
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                prefix, tab, name = line.partition("\t")
                if tab and not line.startswith("#"):
                    _vendors[prefix.strip().upper()] = name.strip()
            break
    return _vendors.get(mac.replace(":", "").replace("-", "").upper()[:6], "")


def update_oui(source: str = "") -> int:
    """Build netscan.oui.txt beside this file from the IEEE's registry.

    With no `source` the registry is downloaded; with one, that file is converted,
    for a machine with no way out or a site that will not serve a script. The result
    is one line per manufacturer block: six hex digits, a tab, the name.
    """
    import csv
    import io
    import urllib.request

    target = pathlib.Path(__file__).resolve().with_name(OUI_FILE)
    try:
        if source:
            text = pathlib.Path(source).read_text(encoding="utf-8", errors="replace")
            origin = source
        else:
            print(f"Downloading {OUI_URL}")
            # A browser's name: the registry's server turns some scripted clients away.
            request = urllib.request.Request(OUI_URL, headers={"User-Agent": "Mozilla/5.0 (netscan)"})
            with urllib.request.urlopen(request, timeout=60) as reply:
                text = reply.read().decode("utf-8", "replace")
            origin = OUI_URL
    except (OSError, ValueError) as e:
        print(f"Could not read the registry: {e}")
        print(f"Download {OUI_URL} in a browser, then run: --update-oui path/to/oui.csv")
        return 1
    vendors = {}
    for row in csv.DictReader(io.StringIO(text)):
        prefix = (row.get("Assignment") or "").strip().upper()
        name = " ".join((row.get("Organization Name") or "").split())
        if len(prefix) == 6 and name and all(c in "0123456789ABCDEF" for c in prefix):
            vendors[prefix] = name
    if not vendors or (not source and len(vendors) < 1000):
        print(f"That was not the registry: {len(vendors)} usable rows. Nothing written.")
        return 1
    lines = [
        "# Network Device Scanner manufacturer table. One block per line: OUI, a tab, the name.",
        f"# Built {time.strftime('%Y-%m-%d')} from {origin}",
        "# Rebuild with: python3 netscan.fap.py --update-oui",
    ] + [f"{prefix}\t{vendors[prefix]}" for prefix in sorted(vendors)]
    try:
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as e:
        print(f"Could not write {target}: {e}")
        return 1
    print(f"Wrote {len(vendors)} manufacturers to {target}")
    return 0


# ── What Details asks a device ───────────────────────────────────────────────
#
# These block, so each is run in a thread. They use plain blocking sockets rather
# than the loop's, which keeps them to calls any Python has.


def ping_ttl(ip: str, timeout: float = 1.0) -> tuple[float | None, int | None]:
    """One echo: the round trip in ms and the TTL the reply arrived with.

    The TTL is not in what an ICMP datagram socket hands back, since the IP header
    is stripped. IP_RECVTTL has the kernel pass it alongside as ancillary data.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
            sock.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)
            began = time.monotonic()
            sock.sendto(echo(1), (ip, 0))
            while True:
                left = timeout - (time.monotonic() - began)
                if left <= 0:
                    return None, None
                sock.settimeout(left)
                data, ancillary, _, _ = sock.recvmsg(1024, socket.CMSG_SPACE(4))
                if len(data) < 8 or data[0] != ECHO_REPLY:
                    continue
                ttl = None
                for level, kind, value in ancillary:
                    if level == socket.IPPROTO_IP and kind == socket.IP_TTL and len(value) >= 4:
                        ttl = struct.unpack("i", value[:4])[0]
                return (time.monotonic() - began) * 1000, ttl
    except OSError:
        return None, None


def ttl_hint(ttl: int) -> str:
    """What usually starts at the TTL this one was counting down from. A hint and no
    more: it is a default that any system can be set away from."""
    if ttl <= 64:
        return "Linux/Mac"
    if ttl <= 128:
        return "Windows"
    return "network gear"


def mac_of(ip: str) -> str:
    """The MAC the kernel has for `ip`, from its neighbour table, or nothing.

    Only a host on this device's own link has one. A host reached through a router
    has the router's, which is not in the table under the host's address at all.
    This device's own address is not a neighbour either, so that is read from the
    interface that holds it.
    """
    try:
        for line in pathlib.Path("/proc/net/arp").read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 4 and fields[0] == ip and fields[3] != "00:00:00:00:00:00":
                return fields[3]
    except OSError:
        pass
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5
        ).stdout
        for line in out.splitlines():
            fields = line.split()
            if "inet" in fields and fields[fields.index("inet") + 1].split("/")[0] == ip:
                return pathlib.Path(f"/sys/class/net/{fields[1]}/address").read_text().strip()
    except (OSError, subprocess.SubprocessError, IndexError):
        pass
    return ""


def is_random_mac(mac: str) -> bool:
    """Whether the address is locally administered, the bit a phone or laptop sets on
    the private address it makes up per network."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


def self_connected(sock: socket.socket) -> bool:
    """Whether a connect "succeeded" by reaching its own socket.

    Checking this device's own address walks through the range the kernel hands out
    source ports from. When the port being tried is the very one the kernel picked
    as the source, TCP's simultaneous open joins the socket to itself and reports
    success, for a port nothing is listening on.
    """
    try:
        return sock.getsockname() == sock.getpeername()
    except OSError:
        return False


def check_ports(ip: str, ports: list[int], timeout: float) -> list[int]:
    """Which of `ports` accept a TCP connection.

    Every connect is started at once and the lot is waited on together, so a batch
    costs one timeout however many ports are in it. A closed port on a host that
    refuses it answers in a round trip and the batch is over almost at once; only a
    host that silently drops what it does not want makes a batch wait the timeout out.
    """
    waiting: dict[int, tuple[socket.socket, int]] = {}  # fd -> (socket, port)
    found: list[int] = []
    poller = select.poll()
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            break  # out of descriptors; what is already out still gets its answer
        sock.setblocking(False)
        try:
            result = sock.connect_ex((ip, port))
        except OSError:
            sock.close()
            continue
        if result == 0:
            found.append(port)
            sock.close()
        elif result == errno.EINPROGRESS:
            waiting[sock.fileno()] = (sock, port)
            poller.register(sock, select.POLLOUT)
        else:
            sock.close()
    deadline = time.monotonic() + timeout
    while waiting:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        # A connect that finished, either way, reports on its socket.
        for fd, _ in poller.poll(left * 1000):
            if fd not in waiting:
                continue
            sock, port = waiting.pop(fd)
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0 and not self_connected(sock):
                found.append(port)
            poller.unregister(fd)
            sock.close()
    for sock, _ in waiting.values():
        sock.close()
    return sorted(found)


def port_batches() -> list[list[int]]:
    """Every port, cut into batches: the likely ones first, then the rest in order."""
    first = sorted(FIRST_PORTS)
    likely = set(FIRST_PORTS)
    rest = [port for port in range(1, 65536) if port not in likely]
    return [first] + [rest[i : i + PORT_BATCH] for i in range(0, len(rest), PORT_BATCH)]


# ── Asking a port what it is ─────────────────────────────────────────────────
#
# A port number says what usually listens there, which is a guess about somebody
# else's machine. What the service says for itself is not. So an open port is
# connected to once more and listened to:
#
#   1. Many services speak first (SSH, FTP, SMTP, POP3, IMAP, VNC, MySQL). Wait a
#      moment for that and read it.
#   2. If it stays quiet, send a plain HTTP request. A web server answers it.
#   3. If that gets nothing sensible, try a TLS handshake and ask again inside it.
#
# Whatever comes back is boiled down to a few words. Nothing coming back is an
# answer too, and the row is left blank.


def clean(text: str, limit: int = WHAT_CHARS) -> str:
    """Printable ASCII only, single spaces, cut to what a row has room for."""
    text = " ".join("".join(c if " " <= c <= "~" else " " for c in text).split())
    return text if len(text) <= limit else text[: limit - 2].rstrip() + ".."


def read_some(sock: socket.socket, wait: float, limit: int = 4096) -> bytes:
    """Whatever arrives within `wait`, and a little after the first of it so a reply
    that comes in two pieces is read as one."""
    data = b""
    sock.settimeout(wait)
    try:
        while len(data) < limit:
            chunk = sock.recv(limit - len(data))
            if not chunk:
                break
            data += chunk
            sock.settimeout(0.25)
    except OSError:  # a timeout is the ordinary way this ends
        pass
    return data


def from_banner(data: bytes) -> str:
    """What a service that spoke first said it is, or nothing if it is not clear."""
    line = data.split(b"\n", 1)[0].decode("latin-1").strip()
    low = line.lower()
    if line.startswith("SSH-"):
        # "SSH-2.0-OpenSSH_9.2p1 Debian-2": the software is the third part.
        parts = line.split("-", 2)
        return clean("ssh " + (parts[2].split()[0] if len(parts) > 2 and parts[2] else ""))
    if line.startswith("RFB "):
        digits = line[4:].split(".")
        try:
            return f"vnc {int(digits[0])}.{int(digits[1])}"
        except (ValueError, IndexError):
            return "vnc"
    if line.startswith("220"):
        if "ftp" in low:
            return clean("ftp " + line[3:].lstrip(" -"))
        if "smtp" in low:
            return clean("smtp " + line[3:].lstrip(" -"))
        return clean(line)
    if line.startswith("+OK"):
        return "pop3"
    if line.startswith("* OK"):
        return "imap"
    # MySQL and MariaDB greet with a packet whose fifth byte is the protocol, 10,
    # followed by the version as a NUL-terminated string.
    if len(data) > 6 and data[4] == 10 and b"\0" in data[5:40]:
        return clean("mysql " + data[5 : data.index(b"\0", 5)].decode("latin-1"))
    # Anything else that is a readable line is shown as it came.
    if line and sum(" " <= c <= "~" for c in line) >= 0.9 * len(line):
        return clean(line)
    return ""


def from_http(data: bytes) -> tuple[int, str]:
    """An HTTP reply as (status, what the server calls itself). Status 0 means this
    was not HTTP. The name is the Server header, or failing that the page's title
    when the page was actually served, since an error page is titled for its error."""
    if not data.startswith(b"HTTP/"):
        return 0, ""
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        status = 1
    server = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("server:")), "")
    if server:
        return status, server.split()[0]
    if status == 200:
        title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if title:
            return status, title.group(1).decode("utf-8", "replace")
    return status, ""


def lenient_tls() -> ssl.SSLContext:
    """A context that will shake hands with anything. Nothing is being trusted here
    and nothing secret is sent: the only question is whether the port speaks TLS,
    and old gear that only speaks an old TLS should still get a yes."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for relax in (
        lambda: setattr(context, "minimum_version", ssl.TLSVersion.TLSv1),
        lambda: context.set_ciphers("DEFAULT:@SECLEVEL=0"),
    ):
        try:
            relax()
        except (ValueError, ssl.SSLError):
            pass
    return context


def identify(ip: str, port: int) -> str:
    """A few words on what is listening on an open port, from what it says itself.
    Nothing, if it says nothing this knows how to read."""
    request = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: netscan\r\nAccept: */*\r\n\r\n".encode()
    plain_status = 0
    try:
        with socket.create_connection((ip, port), timeout=REPLY_WAIT) as sock:
            banner = read_some(sock, BANNER_WAIT)
            if banner:
                said = from_banner(banner)
                # A TLS alert or other binary greeting falls through to the TLS try.
                if said:
                    return said
            else:
                sock.sendall(request)
                plain_status, name = from_http(read_some(sock, REPLY_WAIT))
                # 400 is what an HTTPS port says to a plain request, so it is not
                # taken as the answer until TLS has had its turn.
                if plain_status and plain_status != 400:
                    return clean(f"http {name}")
    except OSError:
        pass
    try:
        with socket.create_connection((ip, port), timeout=REPLY_WAIT) as raw:
            raw.settimeout(REPLY_WAIT)
            with lenient_tls().wrap_socket(raw) as sock:
                sock.sendall(request)
                status, name = from_http(read_some(sock, REPLY_WAIT))
                return clean(f"https {name}") if status else "tls"
    except (OSError, ssl.SSLError):
        pass
    return "http" if plain_status else ""


def full_name(ip: str) -> str:
    """The resolver's name for `ip`, in full, or failing that the host's own."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return asked_name(ip)


# ── What is kept between runs ────────────────────────────────────────────────


class State:
    """What is kept between runs: which network to scan, and the saved devices.

    `source` says where the subnet comes from: "auto" for whichever adapter the
    device routes out of, "manual" for the subnet in `manual`, or the name of one
    adapter. `manual` is kept even while something else is in use, so that going
    back to Manual shows the subnet that was typed last time.
    """

    def __init__(self):
        self.source = "auto"
        self.manual: list[int] | None = None
        self.saved: dict[str, str] = {}  # ip -> name, which may be empty
        try:
            data = json.loads(STATE_FILE.read_text())
            manual = data.get("manual")
            if isinstance(manual, list) and len(manual) == 3 and all(
                isinstance(v, int) and 0 <= v <= 255 for v in manual
            ):
                self.manual = manual
            # A file from before there was a choice: a manual subnet meant "use it".
            source = data.get("source", "manual" if self.manual else "auto")
            if isinstance(source, str) and source and (source != "manual" or self.manual):
                self.source = source
            self.saved = {str(k): str(v) for k, v in dict(data.get("saved", {})).items()}
        except (OSError, ValueError, AttributeError, TypeError):
            pass

    def save(self) -> None:
        try:
            STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            STATE_FILE.write_text(json.dumps(
                {"source": self.source, "manual": self.manual, "saved": self.saved}, indent=2
            ))
        except OSError as e:
            print(f"netscan: could not save state: {e}", flush=True)


# ── The sweep ────────────────────────────────────────────────────────────────


class Scanner:
    """One sweep at a time: who answered, how fast, and what they are called."""

    def __init__(self, redraw):
        self.redraw = redraw
        self.found: dict[str, float] = {}  # ip -> round trip, ms
        self.quiet: dict[str, str] = {}  # ip -> MAC, for hosts that are up but ignore ping
        self.names: dict[str, str] = {}
        self.progress: int | None = None  # percent while sweeping, None when idle
        self.naming = False  # the echoes are done and names are still coming in
        self.error = ""  # why the last sweep could not run, for the subnet row
        # Set when a lookup times out rather than being told "no such name". That is
        # a resolver that cannot be reached, and asking it 250 more times would only
        # hold the end of the sweep back by the timeout each time.
        self.resolver_dead = False
        self.swept = ""  # the prefix the results belong to
        self.task: asyncio.Task | None = None
        # Raised whenever a sweep is started or stopped. A sweep remembers the number
        # it began under and stops writing once it no longer matches: cancelling a
        # task takes a turn of the loop, and a reply can land inside that turn.
        self.generation = 0

    # Whether a sweep is under way, kept as a flag of its own and not read off the
    # task. The sweep draws the screen from inside its own task as its last act, and
    # at that moment the task has not finished yet: asking the task would say
    # "running", the soft key would be drawn as Stop, and nothing would draw it again.
    # The same goes for Stop, where the task has been told to cancel but has not yet.
    running = False

    def start(self, prefix: str) -> None:
        self.stop()
        self.found, self.quiet, self.names, self.swept = {}, {}, {}, prefix
        self.progress, self.resolver_dead, self.error = 0, False, ""
        self.running = True
        self.task = asyncio.get_running_loop().create_task(self.sweep(prefix, self.generation))

    def stop(self) -> None:
        """Stop sweeping. What was found so far stays on screen."""
        self.generation += 1
        if self.task is not None and not self.task.done():
            self.task.cancel()
        self.running, self.progress, self.naming = False, None, False

    def clear(self) -> None:
        self.stop()
        self.found, self.quiet, self.names, self.swept = {}, {}, {}, ""

    async def sweep(self, prefix: str, generation: int) -> None:
        loop = asyncio.get_running_loop()

        def live() -> bool:
            return self.generation == generation

        try:
            sock = icmp_socket()
        except OSError as e:
            print(f"netscan: no ICMP socket: {e}", flush=True)
            self.running, self.progress, self.error = False, None, "ping not allowed"
            self.redraw()
            return
        sent: dict[int, float] = {}  # last octet -> when its echo left
        lookups: list[asyncio.Task] = []
        gate = asyncio.Semaphore(NAME_WORKERS)

        async def listen() -> None:
            while True:
                try:
                    packet = await loop.sock_recv(sock, 1024)
                except OSError:
                    # An ICMP error for some host lands here as an error on the
                    # socket. It is that host's problem, not the sweep's.
                    await asyncio.sleep(0.01)
                    continue
                if len(packet) < 8:
                    continue
                kind, _, _, _, seq = struct.unpack("!BBHHH", packet[:8])
                ip = f"{prefix}.{seq}"
                if kind != ECHO_REPLY or seq not in sent or ip in self.found or not live():
                    continue
                self.found[ip] = (time.monotonic() - sent[seq]) * 1000
                lookups.append(loop.create_task(self.lookup(ip, gate)))
                self.redraw()

        listener = loop.create_task(listen())
        try:
            total, done = PASSES * 254, 0
            for _ in range(PASSES):
                for last in range(1, 255):
                    done += 1
                    if f"{prefix}.{last}" in self.found:
                        continue
                    sent[last] = time.monotonic()
                    try:
                        sock.sendto(echo(last), (f"{prefix}.{last}", 0))
                    except OSError:
                        pass  # no route, or the buffer is full; the next pass retries
                    await asyncio.sleep(SEND_GAP)
                    percent = 100 * done // total
                    if percent != self.progress:
                        self.progress = percent
                        self.redraw()
                await asyncio.sleep(SETTLE)
            # Every address has now been tried, so the neighbour table is as full as
            # it will get: whoever is in it and did not answer is up and ignoring ping.
            if live():
                for ip, mac in neighbours(prefix).items():
                    if ip not in self.found:
                        self.quiet[ip] = mac
                        lookups.append(loop.create_task(self.lookup(ip, gate)))
                if self.quiet:
                    self.redraw()
            # The sweep is over when the names are in, so "scan 100%" does not sit
            # beside rows that are still filling in.
            if lookups and live():
                self.naming = True
                self.redraw()
                await asyncio.gather(*lookups, return_exceptions=True)
        finally:
            listener.cancel()
            await asyncio.gather(listener, return_exceptions=True)
            sock.close()
            if live():
                self.running, self.progress, self.naming = False, None, False
            self.redraw()

    async def lookup(self, ip: str, gate: asyncio.Semaphore) -> None:
        """A name for `ip`, cut to its host part: the resolver's if it has one, and
        otherwise the host's own, asked for over mDNS and NetBIOS. Every step blocks,
        so each goes to a thread."""
        name = ""
        async with gate:
            if not self.resolver_dead:
                try:
                    answer = await asyncio.wait_for(
                        asyncio.to_thread(socket.gethostbyaddr, ip), NAME_TIMEOUT
                    )
                    name = answer[0]
                except asyncio.TimeoutError:
                    self.resolver_dead = True
                except OSError:
                    pass  # no PTR record, which is an answer
            if not name:
                try:
                    name = await asyncio.wait_for(asyncio.to_thread(asked_name, ip), NAME_TIMEOUT)
                except (OSError, asyncio.TimeoutError):
                    pass
        name = name.split(".")[0]
        if name:
            self.names[ip] = name
            self.redraw()


# ── The pinger ───────────────────────────────────────────────────────────────


class Pinger:
    """One saved device at a time. Behaves as the stock Ping app does: changing host
    starts its figures again, Stop and Start on the same host carries them on."""

    def __init__(self):
        self.hosts: list[str] = []
        self.at = 0
        self.active = False  # the Ping view is the one showing
        self.running = True
        self.sock: socket.socket | None = None
        self.seq = 0
        self.woken = asyncio.Event()
        self.reset()

    @property
    def host(self) -> str:
        return self.hosts[self.at] if self.hosts else ""

    def reset(self) -> None:
        self.sent = 0
        self.lost = 0
        self.last = None
        self.best = None
        self.worst = None
        self.total = 0.0

    def open(self, hosts: list[str]) -> None:
        self.hosts, self.at = hosts, 0
        self.active = self.running = True
        self.reset()
        self.woken.set()

    def leave(self) -> None:
        self.active = False
        self.woken.set()

    def choose(self, step: int) -> None:
        if len(self.hosts) > 1:
            self.at = (self.at + step) % len(self.hosts)
            self.reset()
        self.woken.set()

    def toggle(self) -> None:
        self.running = not self.running
        self.woken.set()

    async def pause(self, seconds: float) -> None:
        """Wait, unless a key says not to."""
        try:
            await asyncio.wait_for(self.woken.wait(), seconds)
        except asyncio.TimeoutError:
            pass
        self.woken.clear()

    async def probe(self) -> None:
        host = self.host
        self.seq = (self.seq + 1) & 0xFFFF
        began = time.monotonic()
        self.sent += 1
        try:
            self.sock.sendto(echo(self.seq), (host, 0))
        except OSError:
            self.lost += 1
            return
        ms = await self.answer(self.seq, began)
        if host != self.host:
            return  # the host was changed mid-probe; this answer is not its figure
        if ms is None:
            self.lost += 1
            return
        self.last = ms
        self.total += ms
        self.best = ms if self.best is None else min(self.best, ms)
        self.worst = ms if self.worst is None else max(self.worst, ms)

    async def answer(self, seq: int, began: float):
        """The round trip for one sequence in ms, or None if it never came."""
        loop = asyncio.get_running_loop()
        while True:
            left = PERIOD - (time.monotonic() - began)
            if left <= 0:
                return None
            try:
                packet = await asyncio.wait_for(loop.sock_recv(self.sock, 1024), left)
            except (asyncio.TimeoutError, OSError):
                return None
            if len(packet) < 8:
                continue
            kind, _, _, _, answered = struct.unpack("!BBHHH", packet[:8])
            if kind == ECHO_REPLY and answered == seq:
                return (time.monotonic() - began) * 1000

    async def run(self, draw) -> None:
        """The app's one long-lived coroutine. Idle unless the Ping view is showing."""
        while True:
            if not (self.active and self.running and self.hosts):
                await self.pause(3600)
                draw()
                continue
            if self.sock is None:
                try:
                    self.sock = icmp_socket()
                except OSError as e:
                    print(f"netscan: no ICMP socket: {e}", flush=True)
                    self.running = False
                    continue
            began = time.monotonic()
            await self.probe()
            draw()
            await self.pause(max(0.0, PERIOD - (time.monotonic() - began)))


# ── The app ──────────────────────────────────────────────────────────────────


def main() -> None:
    state = State()
    pinger = Pinger()
    # What Auto resolves to: the /24 as [a, b, c] or None, and the adapter it is on.
    auto = {"octets": None, "name": ""}
    own: set[str] = set()  # every address this device holds, to label its own row
    note = {"text": ""}  # one remark on the subnet row, gone at the next key
    edit = {"octets": [0, 0, 0], "cursor": 0, "error": "", "own": ""}
    # What Details has learned about the one device it is showing. `token` goes up
    # each time the top of the page is asked for, and an answer that comes back to
    # find a different number belongs to a question no longer being asked.
    detail = {"ip": "", "token": 0, "name": "", "mac": "", "vendor": "", "rtt": None, "ttl": None,
              "asked": False,  # name, MAC and ping are in
              "back": None}
    # Port checks, by address, for as long as the app is open. Each is
    #   ports    what has been found open, in numeric order
    #   reached  None until the common ports are in, then the highest port the
    #            in-order pass has finished
    #   state    "running", "done" or "stopped"
    #   what     port -> what it said it is ("" for nothing); a port not in here
    #            yet is still being asked
    # A check that is done or was stopped by its key is settled: Details shows it as
    # it stands and does not start another. One that was left running when the view
    # was closed is thrown away, so there is never a half-finished list on screen
    # that looks like a finished one.
    port_checks: dict[str, dict] = {}
    # Raised to disown whatever port check is out. Kept apart from `detail["token"]`
    # so that asking for the top of the page again leaves a running check alone.
    ports = {"token": 0, "running": False}
    asking = asyncio.Semaphore(IDENTIFY_AT_ONCE)
    batches = port_batches()

    def detect() -> None:
        """Work out what Auto means right now.

        The first adapter that has an address, in the order `adapters` gives them:
        wired ports by name, so eth0 before eth1, then Wi-Fi, then anything else.
        That is a fixed order of preference and not the routing table's opinion, so
        a wired network is scanned in preference to Wi-Fi whichever the device
        happens to reach the internet through. With no adapter addressed, whatever
        the system would route out of is used, which covers a link this did not list.
        """
        connected = [a for a in adapters() if a["ip"]]
        first = connected[0] if connected else None
        ip = first["ip"] if first else local_ip()
        auto["octets"] = [int(part) for part in ip.split(".")[:3]] if ip else None
        auto["name"] = first["name"] if first else ""
        edit["own"] = ip or ""
        own.clear()
        own.update(a["ip"] for a in connected)
        if ip:
            own.add(ip)

    def subnet_of(ip: str) -> list[int] | None:
        return [int(part) for part in ip.split(".")[:3]] if ip else None

    def octets() -> list[int] | None:
        """The /24 to scan, from wherever Network says it comes from. None when
        that place has nothing to give: no route out, or an adapter with no address."""
        if state.source == "manual":
            return state.manual
        if state.source == "auto":
            return auto["octets"]
        return subnet_of(adapter_ip(state.source))

    def prefix() -> str:
        chosen = octets()
        return ".".join(str(v) for v in chosen) if chosen else ""

    detect()

    # ── Devices ──

    def devices() -> list[str]:
        return sorted(set(scanner.found) | set(scanner.quiet) | set(state.saved), key=ip_key)

    def name_of(ip: str) -> str:
        return scanner.names.get(ip) or state.saved.get(ip, "") or ("this device" if ip in own else "")

    def device_items():
        if scanner.naming:
            status = "names.."
        elif scanner.progress is not None:
            status = f"scan {scanner.progress}%"
        elif note["text"] or scanner.error:
            status = note["text"] or scanner.error
        elif scanner.swept:
            status = f"{len(scanner.found) + len(scanner.quiet)} up"
        else:
            status = state.source  # "auto", "manual", or the adapter's name
        if prefix():
            head = f"{prefix()}.0/24"
        else:
            head = "No network" if state.source in ("auto", "manual") else "No address"
        rows = [flipctl.item(head, status=status)]
        panel = flipctl.theme("panel_w", 256) - 2 * flipctl.theme("margin_h", 8)
        for ip in devices():
            tag = "saved" if ip in state.saved else ""
            answered = ip in scanner.found
            if answered:
                right = name_of(ip) or f"{scanner.found[ip]:.0f} ms"
            elif ip in scanner.quiet:
                # Up, by the evidence of ARP, and not answering echoes.
                right = name_of(ip) or "no ping"
            else:
                # A saved device the last sweep did not hear from, or one saved on
                # another subnet than the one being looked at.
                swept = scanner.swept and not scanner.running and ip.startswith(scanner.swept + ".")
                right = "no reply" if swept else name_of(ip)
            room = panel - flipctl.text_width(ip) - flipctl.text_width(tag) - ROW_SPARE
            rows.append(flipctl.item(ip, status=fit(right, room), tag=tag, dim=not answered))
        return rows

    def highlighted() -> str:
        """The host under the cursor, or nothing when the cursor is on the subnet row."""
        listed = devices()
        at = devices_view.selected - 1
        return listed[at] if 0 <= at < len(listed) else ""

    def ping_targets() -> list[str]:
        """What Ping would ping: the list if there is one, else the highlighted host.

        The list wins even when the cursor is on a host that is not on it. Building a
        list is a deliberate act and one stray cursor position should not undo it.
        """
        return sorted(state.saved, key=ip_key) or ([highlighted()] if highlighted() else [])

    devices_view = flipctl.Menu(
        items=device_items,
        # Two of the keys are named for what is under the cursor: on the subnet row
        # they are about the subnet and the app, on a host they are about the host.
        buttons=lambda: [
            "Close",
            "Details" if highlighted() else "Network",
            "",
            "Ping" if highlighted() else "Tip",
            "Stop" if scanner.running else "Scan",
        ],
    )

    def redraw_scan() -> None:
        """Whichever of the two views that show the Scan key is up."""
        devices_view.redraw()
        tip_view.redraw()

    scanner = Scanner(redraw_scan)

    def open_editor() -> None:
        detect()
        # Start from the subnet typed last time, or failing that the one in use.
        edit["octets"] = list(state.manual or octets() or [192, 168, 1])
        edit["cursor"] = 8  # the ones of the third octet, the digit most often changed
        edit["error"] = ""
        editor_view.show()

    def open_ping() -> None:
        hosts = ping_targets()
        if not hosts:
            return  # the key has no label in this state; it does nothing
        scanner.stop()
        ping_view.offset = 0
        pinger.open(hosts)
        ping_view.show()

    def toggle_scan() -> None:
        if scanner.running:
            scanner.stop()
        else:
            detect()
            if prefix():
                scanner.start(prefix())
            else:
                note["text"] = "pick a network"

    @devices_view.on_key
    def _(key):
        note["text"] = ""
        if key is flipctl.Key.RUN:
            toggle_scan()
        elif key is flipctl.Key.VIEW:
            # One key, named for what is under the cursor.
            if highlighted():
                open_details(highlighted(), devices_view)
            else:
                open_network()
        elif key is flipctl.Key.EDIT:
            if highlighted():
                open_ping()
            else:
                tip_view.show()
        elif key is flipctl.Key.RIGHT and highlighted():
            open_details(highlighted(), devices_view)
        elif key is flipctl.Key.OK:
            if not highlighted():
                open_network()
            else:
                ip = highlighted()
                if ip in state.saved:
                    del state.saved[ip]
                else:
                    state.saved[ip] = scanner.names.get(ip, "")
                state.save()
        else:
            return False
        return True

    # ── Tip ──
    #
    # A script has three kinds of view and no way to draw one over another, so the
    # tip is a page of its own and not a panel over the list. It keeps the list's
    # soft keys, and every key on it does what it would have done on the list, so it
    # behaves as something laid over that page: any key puts it away.

    def tip_rows():
        return [
            flipctl.heading("Tip"),
            flipctl.rule(),
            # Broken by hand to the row's width. flipctl.wrap measures another font.
            flipctl.text("After a scan, press Enter on a"),
            flipctl.text("device to add it to a saved list."),
            flipctl.text("Ping starts at the lowest IP on"),
            flipctl.text("the list, and Host steps through"),
            flipctl.text("the rest in order. Press Enter"),
            flipctl.text("again to remove a device."),
            flipctl.rule(),
        ]

    tip_view = flipctl.Detail(
        rows=tip_rows,
        buttons=lambda: ["Close", "Network", "", "Tip", "Stop" if scanner.running else "Scan"],
    )

    @tip_view.on_key
    def _(key):
        Key = flipctl.Key
        if key is Key.ESCAPE:
            return False  # Close closes the app, as it does on the list
        if key is Key.VIEW:
            open_network()
            return True
        devices_view.show()
        if key is Key.RUN:
            toggle_scan()
        elif key in (Key.UP, Key.DOWN) and devices():
            # The arrow is acted on as well as putting the tip away: the cursor was
            # on the subnet row, so Down is the first host and Up wraps to the last.
            devices_view.selected = 1 if key is Key.DOWN else len(devices())
        return True

    # ── Details ──

    async def probe(ip: str, token: int) -> None:
        """The top of the page: ping, TTL, MAC and name, drawing as each lands."""

        def current() -> bool:
            return detail["token"] == token

        try:
            rtt, ttl = await asyncio.to_thread(ping_ttl, ip)
            if not current():
                return
            detail["rtt"], detail["ttl"] = rtt if rtt is not None else detail["rtt"], ttl
            # After the ping, because the ping is what puts the device in the table.
            detail["mac"] = mac_of(ip) or scanner.quiet.get(ip, "")
            if detail["mac"] and not is_random_mac(detail["mac"]):
                # In a thread: the first lookup reads the whole table off disk.
                vendor = await asyncio.to_thread(vendor_of, detail["mac"])
                if not current():
                    return
                detail["vendor"] = vendor
            details_view.redraw()
            try:
                name = await asyncio.wait_for(asyncio.to_thread(full_name, ip), NAME_TIMEOUT)
            except asyncio.TimeoutError:
                name = ""
            if current():
                detail["name"] = name or name_of(ip)
        except Exception as e:  # a probe that breaks must not leave "..." up
            print(f"netscan: details for {ip}: {e!r}", flush=True)
        finally:
            if current():
                detail["asked"] = True
                details_view.redraw()

    def ask(ip: str) -> None:
        detail["token"] += 1
        detail.update(ip=ip, name=name_of(ip), mac="", vendor="", ttl=None, asked=False,
                      rtt=scanner.found.get(ip))
        asyncio.get_running_loop().create_task(probe(ip, detail["token"]))

    async def check(ip: str, entry: dict, token: int) -> None:
        """Every port, a batch at a time, each batch in a thread and the view drawn
        in between. That gap is also where a Stop or a Back is noticed.

        `entry` is handed in, not looked up: a check started and abandoned in the
        same breath has had its record removed by the time this first runs.
        """

        def current() -> bool:
            return ports["token"] == token

        try:
            for n, batch in enumerate(batches):
                if not current():
                    return
                timeout = COMMON_TIMEOUT if n == 0 else SWEEP_TIMEOUT
                found = await asyncio.to_thread(check_ports, ip, batch, timeout)
                if not current():
                    return  # stopped or left; this batch's answer is not wanted
                entry["ports"] = sorted(set(entry["ports"]) | set(found))
                for port in found:
                    asyncio.get_running_loop().create_task(name_port(ip, entry, port))
                # After the common batch the pass runs in order, so the last port of
                # a batch is a line under which the list is final: a port below it
                # that is not listed is closed, with no need to wait for the end.
                entry["reached"] = 0 if n == 0 else batch[-1]
                details_view.redraw()
            entry["reached"] = 65535
        except Exception as e:
            print(f"netscan: ports for {ip}: {e!r}", flush=True)
        finally:
            if current():
                # The flag before the draw: the soft key is drawn from it, and this
                # is the last draw there will be.
                entry["state"] = "done" if entry["reached"] == 65535 else "stopped"
                ports["running"] = False
                details_view.redraw()

    async def name_port(ip: str, entry: dict, port: int) -> None:
        """Ask one open port what it is and put the answer on its row.

        Not tied to the port check's token: a port found before Stop was pressed is
        still on the list, so it still gets its name. An entry that was thrown away
        gets written to as well, which harms nothing, since nothing reads it.
        """
        async with asking:
            try:
                said = await asyncio.wait_for(asyncio.to_thread(identify, ip, port), IDENTIFY_LIMIT)
            except Exception:  # a timeout, or a reply this could not make sense of
                said = ""
        entry["what"][port] = said
        details_view.redraw()

    def port_note(entry: dict, port: int) -> str:
        """The right-hand side of a port's row."""
        if port not in entry["what"]:
            return "..."
        said = entry["what"][port]
        if said:
            return said
        return ASSUMED[port] + "?" if port in ASSUMED else ""

    def start_ports(ip: str) -> None:
        """A fresh check. Whatever was known about this address's ports is dropped
        now, not when the new answer is in, so a check abandoned half way cannot
        leave the old list standing in for it."""
        ports["token"] += 1
        ports["running"] = True
        entry = port_checks[ip] = {"ports": [], "reached": None, "state": "running", "what": {}}
        asyncio.get_running_loop().create_task(check(ip, entry, ports["token"]))

    def stop_ports() -> None:
        """Stop by the key. What was found is kept and counts as this device's list."""
        ports["token"] += 1
        ports["running"] = False
        entry = port_checks.get(detail["ip"])
        if entry:
            entry["state"] = "stopped"

    def abandon_ports() -> None:
        """Leaving the view with a check still going. Nothing of it is kept."""
        if ports["running"]:
            ports["token"] += 1
            ports["running"] = False
            port_checks.pop(detail["ip"], None)

    def open_details(ip: str, back) -> None:
        """Show `ip`, and go back to the view `back` when done. Opened from Ping, the
        pinger is left alone: it keeps probing and keeps its figures while this view
        is up, and is where it would have been when the Ping view comes back."""
        detail["back"] = back
        details_view.offset = 0
        ask(ip)
        if port_checks.get(ip, {}).get("state") not in ("done", "stopped"):
            start_ports(ip)
        details_view.show()

    def details_rows():
        ip, mac = detail["ip"], detail["mac"]
        waiting = "-" if detail["asked"] else "..."
        rows = [
            flipctl.heading(ip, "saved" if ip in state.saved else ""),
            flipctl.pair("Name", fit(detail["name"], 170) or ("this device" if ip in own else waiting)),
            flipctl.pair("MAC", mac or waiting),
        ]
        if mac and is_random_mac(mac):
            # A made-up address has no manufacturer to look up.
            rows.append(flipctl.pair("MAC type", "private/random", dim=True))
        elif detail["vendor"]:
            rows.append(flipctl.pair("Vendor", clean(detail["vendor"]), dim=True))
        if detail["rtt"] is not None:
            rows.append(flipctl.pair("Ping", f"{detail['rtt']:.1f} ms"))
        else:
            rows.append(flipctl.pair("Ping", "no reply" if detail["asked"] else "..."))
        if detail["ttl"] is not None:
            rows.append(flipctl.pair("TTL", f"{detail['ttl']}  {ttl_hint(detail['ttl'])}"))
        rows.append(flipctl.rule())
        # The right of the row says where the check stands. The ports are listed
        # under it one to a row, always in numeric order, so a port has one place it
        # can be and a glance says whether it is there. Up and Down scroll.
        entry = port_checks.get(ip) or {"ports": [], "reached": None, "state": "none", "what": {}}
        found, reached = entry["ports"], entry["reached"]
        if entry["state"] == "running":
            where = f"checked to {reached}" if reached else "checking.."
        elif entry["state"] == "stopped":
            # How far it got is the caveat on the list, so it is what the row says.
            where = f"stopped at {reached}" if reached else "stopped"
        elif entry["state"] == "done":
            where = f"{len(found)} found" if found else "none"
        else:
            where = "not checked"
        rows.append(flipctl.pair("Open ports", where))
        rows += [flipctl.pair(f"  {port}", port_note(entry, port), dim=True) for port in found]
        return rows

    details_view = flipctl.Detail(
        rows=details_rows,
        buttons=lambda: [
            "Back",
            "Unsave" if detail["ip"] in state.saved else "Save",
            "",
            "Again",  # the top of the page: ping, TTL, MAC, name
            "Stop" if ports["running"] else "Ports",
        ],
    )

    @details_view.on_key
    def _(key):
        Key = flipctl.Key
        if key is Key.RUN:
            if ports["running"]:
                stop_ports()
            else:
                start_ports(detail["ip"])
        elif key is Key.EDIT:
            ask(detail["ip"])
        elif key is Key.VIEW:
            ip = detail["ip"]
            if ip in state.saved:
                del state.saved[ip]
            else:
                state.saved[ip] = scanner.names.get(ip) or detail["name"].split(".")[0]
            state.save()
        elif key in (Key.ESCAPE, Key.BACK, Key.LEFT):
            detail["token"] += 1  # whatever is still out is no longer wanted
            abandon_ports()
            (detail["back"] or devices_view).show()
        else:
            return False
        return True

    # ── Network ──
    #
    # One list answers both "which adapter" and "which subnet", because they are
    # one question: which network to scan. Picking an adapter means its subnet,
    # whatever that is today. Two settings side by side could disagree (this adapter,
    # that subnet) and one list cannot.

    choices: list[str] = []  # the `source` each row stands for, as last drawn

    def network_items():
        detect()
        shown = lambda ip: ".".join(ip.split(".")[:3]) + ".0/24"
        current = lambda source: "in use" if state.source == source else ""
        choices.clear()
        route = ".".join(str(v) for v in auto["octets"]) + ".0/24" if auto["octets"] else "no network"
        # Auto names the adapter it has settled on, so the choice is not a mystery.
        label = f"Auto: {auto['name']}" if auto["name"] else "Auto"
        rows = [flipctl.item(label, status=route, tag=current("auto"))]
        choices.append("auto")
        everything = adapters()
        # Only adapters with a network to offer are listed: a port with nothing
        # plugged in is not a choice. The one exception is the adapter in use. If it
        # has lost its address or been unplugged it keeps its row, saying so, so the
        # choice in force is never missing from the list of choices.
        listed = [a for a in everything if a["ip"] or a["name"] == state.source]
        if state.source not in ("auto", "manual") and state.source not in [a["name"] for a in everything]:
            listed.append({"name": state.source, "ip": "", "wifi": False, "link": False, "gone": True})
        for adapter in listed:
            if adapter.get("gone"):
                status = "not present"
            elif adapter["ip"]:
                status = shown(adapter["ip"])
            else:
                status = "no address" if adapter["link"] else "no link"
            tag = current(adapter["name"]) or ("Wi-Fi" if adapter["wifi"] else "")
            rows.append(flipctl.item(adapter["name"], status=status, tag=tag, dim=not adapter["ip"]))
            choices.append(adapter["name"])
        typed = ".".join(str(v) for v in state.manual) + ".0/24" if state.manual else "set a subnet"
        rows.append(flipctl.item("Manual", status=typed, tag=current("manual")))
        choices.append("manual")
        return rows

    network_view = flipctl.Menu(
        items=network_items,
        buttons=lambda: ["Back", "", "", "", "Edit" if chosen() == "manual" else "Use"],
    )

    def chosen() -> str:
        at = network_view.selected
        return choices[at] if 0 <= at < len(choices) else "auto"

    def open_network() -> None:
        network_items()  # fills `choices`, so the cursor can start on the one in use
        network_view.selected = choices.index(state.source) if state.source in choices else 0
        network_view.show()

    @network_view.on_key
    def _(key):
        Key = flipctl.Key
        if key in (Key.OK, Key.RUN):
            if chosen() == "manual":
                open_editor()
            else:
                state.source = chosen()
                subnet_changed()
        elif key in (Key.ESCAPE, Key.BACK, Key.LEFT):
            devices_view.show()
        else:
            return False
        return True

    # ── Subnet ──

    def editor_rows():
        if edit["error"]:
            remark = edit["error"]
        elif edit["own"]:
            remark = "This device IP address: " + edit["own"]
        else:
            remark = "This device has no IP address"
        return [
            flipctl.heading("Subnet to scan", "/24"),
            flipctl.rule(),
            flipctl.text(render(edit["octets"], edit["cursor"])),
            flipctl.rule(),
            flipctl.text("Select digit: Left / Right arrows", dim=True),
            flipctl.text("Change digit: Up / Down arrows", dim=True),
            flipctl.text(remark, dim=True),
        ]

    editor_view = flipctl.Detail(rows=editor_rows, buttons=["Cancel", "", "", "Auto", "Save"])

    def subnet_changed() -> None:
        """The results on screen were another network's. Saved devices stay."""
        scanner.clear()
        state.save()
        devices_view.selected = 0
        devices_view.show()

    @editor_view.on_key
    def _(key):
        Key = flipctl.Key
        if key in (Key.LEFT, Key.RIGHT):
            edit["cursor"] = (edit["cursor"] + (1 if key is Key.RIGHT else -1)) % 9
        elif key in (Key.UP, Key.DOWN):
            n, place = divmod(edit["cursor"], 3)
            edit["octets"][n] = bump(edit["octets"][n], place, 1 if key is Key.UP else -1)
            edit["error"] = ""
        elif key in (Key.OK, Key.RUN):
            edit["error"] = problem(edit["octets"])
            if not edit["error"]:
                state.manual, state.source = list(edit["octets"]), "manual"
                subnet_changed()
        elif key is Key.EDIT:
            # Back to following the device's own network. The typed subnet is kept
            # for next time; it is just no longer the one in use.
            state.source = "auto"
            subnet_changed()
        elif key in (Key.ESCAPE, Key.BACK):
            open_network()
        else:
            return False
        return True

    # ── Ping ──

    def ping_rows():
        got = pinger.sent - pinger.lost
        loss = (100 * pinger.lost // pinger.sent) if pinger.sent else 0
        average = (pinger.total / got) if got else None

        def ms(value):
            return "-" if value is None else f"{value:.1f} ms"

        label = fit(name_of(pinger.host), 120) or "Host"
        count = f"  {pinger.at + 1}/{len(pinger.hosts)}" if len(pinger.hosts) > 1 else ""
        return [
            flipctl.pair(label, pinger.host + count),
            flipctl.pair("Last", ms(pinger.last)),
            flipctl.pair("Average", ms(average)),
            flipctl.rule(),
            flipctl.pair("Best", ms(pinger.best), dim=True),
            flipctl.pair("Worst", ms(pinger.worst), dim=True),
            flipctl.pair("Sent", str(pinger.sent), dim=True),
            flipctl.gauge("Loss", f"{loss}%", loss),
        ]

    ping_view = flipctl.Detail(
        rows=ping_rows,
        buttons=lambda: [
            "Back",
            "Details",
            "",
            "Host" if len(pinger.hosts) > 1 else "",
            "Stop" if pinger.running else "Start",
        ],
        fit_gauges=True,
    )

    @ping_view.on_key
    def _(key):
        Key = flipctl.Key
        if key is Key.RUN:
            pinger.toggle()
        elif key is Key.VIEW:
            open_details(pinger.host, ping_view)
        elif key in (Key.EDIT, Key.RIGHT):
            pinger.choose(1)  # does nothing with one host
        elif key is Key.LEFT:
            pinger.choose(-1)
        elif key in (Key.ESCAPE, Key.BACK):
            pinger.leave()
            devices_view.show()
        else:
            return False
        return True

    devices_view.run(pinger.run(ping_view.redraw))


if __name__ == "__main__":
    if "--update-oui" in sys.argv:
        after = sys.argv[sys.argv.index("--update-oui") + 1 :]
        sys.exit(update_oui(after[0] if after else ""))
    if flipctl is None:
        sys.exit("Network Device Scanner runs under the Flipper OS Python Runtime. From a shell it only does --update-oui.")
    main()

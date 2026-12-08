"""Discover the devices on the local network - the recon step after cracking WiFi.

Once you are on the network (joined with the recovered password) this sweeps the
local subnet, reads the ARP table for each device's IP and MAC, and makes a best
effort at a name (reverse DNS, plus the MAC's vendor and the obvious roles - this
machine and the gateway). Only scan a network you own or are authorised to test.
"""
import errno
import ipaddress
import queue
import re
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

_ARP_RE = re.compile(r"\(([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\) at ([0-9a-fA-F:]+)")

# only well-known, stable OUI prefixes (first three MAC octets) - a wrong vendor
# guess looks worse than none, so reverse DNS and the device's role are preferred.
_OUI: Dict[str, str] = {
    "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "00:1c:42": "Parallels", "00:16:3e": "Xen",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
}


@dataclass
class Device:
    ip: str
    mac: str = ""
    host: str = ""            # reverse-DNS hostname, if any
    role: str = ""            # "this device" / "gateway"
    vendor: str = ""          # best-effort from the MAC OUI
    kind: str = ""            # guess from open ports, e.g. "iPhone / iPad", "Windows PC"

    @property
    def ip_key(self) -> Tuple[int, ...]:
        try:
            return tuple(int(p) for p in self.ip.split("."))
        except ValueError:
            return (0, 0, 0, 0)

    @property
    def name(self) -> str:
        parts = []
        if self.role:
            parts.append(self.role)
        if self.host:
            parts.append(self.host)
        elif self.vendor:
            parts.append(self.vendor)
        if self.kind:
            parts.append(self.kind)
        if not parts:
            parts.append("randomized MAC" if is_random_mac(self.mac) else "unknown device")
        return " · ".join(parts)


def _run(cmd: List[str], timeout: float = 4.0) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def _norm_mac(mac: str) -> str:
    parts = mac.lower().split(":")
    if len(parts) != 6:
        return ""
    return ":".join(p.zfill(2) for p in parts)


def vendor_of(mac: str) -> str:
    return _OUI.get(mac[:8], "") if mac else ""


def is_random_mac(mac: str) -> bool:
    """True if the MAC is locally administered - i.e. a privacy-randomized address,
    as iPhones and recent laptops use. (The 0x02 bit of the first octet.)"""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


def iface_ipv4(iface: str = "en0") -> Tuple[Optional[str], Optional[str]]:
    """The interface's own IPv4 address and subnet mask (None if it isn't up)."""
    ip = _run(["ipconfig", "getifaddr", iface]).strip() or None
    mask = _run(["ipconfig", "getoption", iface, "subnet_mask"]).strip() or None
    return ip, mask


def default_gateway() -> Optional[str]:
    m = re.search(r"gateway:\s*([0-9.]+)", _run(["route", "-n", "get", "default"]))
    return m.group(1) if m else None


def arp_table() -> Dict[str, str]:
    """Current IP -> MAC map from the system ARP cache."""
    table: Dict[str, str] = {}
    for line in _run(["arp", "-an"]).splitlines():
        m = _ARP_RE.search(line)
        if not m:
            continue
        ip, mac = m.group(1), _norm_mac(m.group(2))
        if mac and mac != "ff:ff:ff:ff:ff:ff" and not ip.endswith(".255"):
            table[ip] = mac
    return table


def subnet_of(ip: str, mask: Optional[str]) -> ipaddress.IPv4Network:
    """The network to sweep - from the real mask, capped at /24 so a wide mask
    (or a corporate /16) can't turn into a 65k-host sweep."""
    for spec in (f"{ip}/{mask}" if mask else None, f"{ip}/24"):
        if not spec:
            continue
        try:
            net = ipaddress.ip_network(spec, strict=False)
            if net.num_addresses > 256:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
            return net
        except ValueError:
            continue
    return ipaddress.ip_network(f"{ip}/24", strict=False)


def reverse_name(ip: str, timeout: float = 0.4) -> str:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)


def _dns_name(data: bytes, off: int) -> str:
    """Decode a (possibly compressed) DNS name starting at off."""
    labels, hops = [], 0
    while off < len(data) and hops < 32:
        n = data[off]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:
            off = ((n & 0x3F) << 8) | data[off + 1]
            hops += 1
            continue
        labels.append(data[off + 1:off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
    return ".".join(labels)


def mdns_name(ip: str, timeout: float = 0.8) -> str:
    """Ask Bonjour (multicast DNS) who owns ip - Apple devices answer with
    their device name, e.g. 'ASAs-iPhone'."""
    qname = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\0"
    pkt = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + q + struct.pack("!HH", 12, 0x8001)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, ("224.0.0.251", 5353))
        data, _ = s.recvfrom(4096)
        ancount = struct.unpack("!H", data[6:8])[0]
        off = 12 + len(q) + 4 if struct.unpack("!H", data[4:6])[0] else 12
        for _ in range(ancount):
            while data[off] and data[off] & 0xC0 != 0xC0:   # skip owner name
                off += 1 + data[off]
            off += 2 if data[off] & 0xC0 == 0xC0 else 1
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:
                name = _dns_name(data, off)
                return name[:-6] if name.endswith(".local") else name
            off += rdlen
    except (OSError, struct.error, IndexError):
        pass
    finally:
        s.close()
    return ""


def netbios_name(ip: str, timeout: float = 0.8) -> str:
    """NetBIOS node-status query (UDP 137) - Windows PCs answer with their
    computer name unless the firewall drops it (Public network profile)."""
    pkt = struct.pack("!6H", 0x4d49, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0" + struct.pack("!HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(2048)
        for i in range(data[56]):
            entry = data[57 + 18 * i:57 + 18 * i + 18]
            flags = struct.unpack("!H", entry[16:18])[0]
            if entry[15] == 0 and not flags & 0x8000:      # workstation, unique name
                return entry[:15].decode("ascii", "replace").strip()
    except (OSError, struct.error, IndexError):
        pass
    finally:
        s.close()
    return ""


def resolve_name(ip: str) -> str:
    """Best name we can get: reverse DNS, then Bonjour, then NetBIOS."""
    for fn in (reverse_name, mdns_name, netbios_name):
        name = fn(ip)
        if name and name != ip:
            return name
    return ""


def _ping(ip: str) -> bool:
    try:
        r = subprocess.run(["ping", "-c", "1", "-t", "1", ip],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    except OSError:
        return False


# Ports worth knocking on when ARP is hidden. A refused connection still proves
# a host is there; the open ones hint at what kind of device it is.
PROBE_PORTS = (62078, 445, 139, 135, 3389, 22, 80, 443, 548, 5000, 7000, 8080)
_PORT_KIND = (
    (62078, "iPhone / iPad"),
    (3389, "Windows PC"),
    (135, "Windows PC"),
    (445, "Windows / file sharing"),
    (548, "Mac"),
    (7000, "Apple device"),
    (22, "SSH host"),
)


def _probe_ports(ip: str, ports=PROBE_PORTS, timeout: float = 0.6) -> Tuple[bool, List[int]]:
    """TCP-knock a few ports. Returns (alive, open_ports); a refusal counts as alive."""
    alive = False
    opened: List[int] = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            rc = s.connect_ex((ip, p))
        except OSError:
            rc = -1
        finally:
            s.close()
        if rc == 0:
            alive = True
            opened.append(p)
        elif rc in (errno.ECONNREFUSED, errno.ECONNRESET):
            alive = True
    return alive, opened


def kind_from_ports(ports: List[int]) -> str:
    for p, kind in _PORT_KIND:
        if p in ports:
            return kind
    return ""


def arp_hidden(table: Dict[str, str], self_mac: str) -> bool:
    """macOS's Local Network privacy blanks the ARP table and our own MAC
    (02:00:00:00:00:00) for apps that haven't been allowed."""
    return self_mac in ("", "02:00:00:00:00:00") and not table


class NetScanner:
    """Ping-sweeps the local subnet in a background thread, then reports the
    devices it found (IP, MAC, name). Same start/stop/callback shape as WifiCracker."""

    def __init__(self, iface: str = "en0", workers: int = 48, ssid: str = "",
                 on_log: Callable[[str], None] = lambda s: None,
                 on_progress: Callable[[int, int], None] = lambda done, total: None):
        self.iface = iface
        self.workers = workers
        self.ssid = ssid
        self.on_log = on_log
        self.on_progress = on_progress
        self.devices: List[Device] = []
        self.done = False
        self.error: Optional[str] = None
        self.ip: Optional[str] = None
        self.gateway: Optional[str] = None
        self.masked = False               # macOS hid the ARP table / MACs from us
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self.run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> List[Device]:
        self.ip, mask = iface_ipv4(self.iface)
        if not self.ip:
            self.error = (f"{self.iface} has no IPv4 address - join the network first "
                          "(connect to the hotspot with the recovered password)")
            self.on_log(f"[net] {self.error}")
            self.done = True
            return []
        self.gateway = default_gateway()
        net = subnet_of(self.ip, mask)
        hosts = [str(h) for h in net.hosts()]
        self.on_log(f"[net] scanning {net} ({len(hosts)} addresses) on {self.iface}…")

        # phase 1: ping sweep (also fills the ARP cache)
        responders = set(self._sweep(hosts, _ping, 0, 2 * len(hosts)))
        if self._stop.is_set():
            return self._stopped()

        table = arp_table()
        own_mac = _self_mac(self.iface)
        self.masked = arp_hidden(table, own_mac)
        if self.masked:
            self.on_log("[net] macOS is hiding the ARP table from this app - "
                        "falling back to probing ports on every address")

        # phase 2: TCP knock - finds hosts that drop ping (e.g. a firewalled PC
        # is only visible here or via ARP) and hints at what each device is
        probe_hits: Dict[str, List[int]] = {}

        nb_names: Dict[str, str] = {}

        def knock(h: str) -> bool:
            alive, opened = _probe_ports(h)
            if alive:
                probe_hits[h] = opened
                return True
            # Windows on a Private network drops ping and TCP but still answers
            # NetBIOS name queries, which also give us its computer name
            name = netbios_name(h)
            if name:
                nb_names[h] = name
                probe_hits[h] = []
                return True
            return False

        targets = [h for h in hosts if h != self.ip]
        self._sweep(targets, knock, len(hosts), 2 * len(hosts))
        if self._stop.is_set():
            return self._stopped()

        ips = set(table) | responders | set(probe_hits) | {self.ip}
        found: List[Device] = []
        for ip in ips:
            try:
                if ipaddress.ip_address(ip) not in net:
                    continue
            except ValueError:
                continue
            mac = table.get(ip, "")
            if ip == self.ip and not self.masked:
                mac = mac or own_mac
            d = Device(ip=ip, mac=mac, vendor=vendor_of(mac) if mac else "",
                       kind=kind_from_ports(probe_hits.get(ip, [])))
            if ip == self.ip:
                d.role = "this device"
                d.kind = ""
            elif ip == self.gateway:
                d.role = f"gateway · {self.ssid}" if self.ssid else "gateway"
            if ip in nb_names:
                d.host, d.kind = nb_names[ip], d.kind or "Windows PC"
            else:
                d.host = resolve_name(ip)
            found.append(d)

        self.on_progress(2 * len(hosts), 2 * len(hosts))
        found.sort(key=lambda d: d.ip_key)
        self.devices = found
        self.on_log(f"[net] found {len(found)} device" + ("" if len(found) == 1 else "s"))
        self.done = True
        return found

    def _stopped(self) -> List[Device]:
        self.on_log("[net] scan stopped")
        self.done = True
        return self.devices

    def _sweep(self, items: List[str], fn: Callable[[str], bool],
               offset: int, total: int) -> List[str]:
        """Run fn over items on a bounded thread pool; return the items it said yes to."""
        q: "queue.Queue[str]" = queue.Queue()
        for h in items:
            q.put(h)
        hits: List[str] = []
        done = [0]
        lock = threading.Lock()

        def worker():
            while not self._stop.is_set():
                try:
                    h = q.get_nowait()
                except queue.Empty:
                    return
                ok = fn(h)
                with lock:
                    if ok:
                        hits.append(h)
                    done[0] += 1
                    if done[0] % 8 == 0 or done[0] == len(items):
                        self.on_progress(offset + done[0], total)

        threads = [threading.Thread(target=worker, daemon=True)
                   for _ in range(max(1, min(self.workers, len(items))))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return hits


def _self_mac(iface: str = "en0") -> str:
    m = re.search(r"ether\s+([0-9a-fA-F:]+)", _run(["ifconfig", iface]))
    return _norm_mac(m.group(1)) if m else ""


def scan(iface: str = "en0") -> List[Device]:
    """Blocking convenience wrapper - sweep and return the devices."""
    s = NetScanner(iface)
    s.run()
    return s.devices

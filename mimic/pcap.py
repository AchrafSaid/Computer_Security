"""Extract WPA/WPA2 handshakes from a packet capture, replacing hcxtools.

Reads .pcap (classic libpcap) and .pcapng files, walks the 802.11 frames
(radiotap or bare), and pulls out what the cracker needs:

  * the SSID            - from a Beacon or Probe Response
  * the ANonce          - from EAPOL message 1
  * the SNonce + MIC    - from EAPOL message 2
  * a PMKID             - from the RSN key-data of message 1, when present

and returns them as mimic.wifi.Handshake objects. Only use captures from a
network you own or are authorised to test.
"""
import struct
from typing import Dict, List, Optional, Tuple

from . import wifi

LINKTYPE_ETHERNET = 1
LINKTYPE_IEEE802_11 = 105
LINKTYPE_RADIOTAP = 127
LINKTYPE_PPI = 192

EAPOL_ETHERTYPE = 0x888E
LLC_SNAP_EAPOL = bytes.fromhex("aaaa03000000") + EAPOL_ETHERTYPE.to_bytes(2, "big")


# --------------------------------------------------------------------------- #
# container formats: pcap and pcapng  ->  (linktype, [frame_bytes])
# --------------------------------------------------------------------------- #
def read_frames(path: str) -> Tuple[int, List[bytes]]:
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) < 4:
        raise ValueError("file too small to be a capture")
    magic = blob[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",
                 b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"):
        return _read_pcap(blob)
    if magic == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(blob)
    raise ValueError("not a pcap or pcapng file (bad magic)")


def _read_pcap(blob: bytes) -> Tuple[int, List[bytes]]:
    le = blob[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    e = "<" if le else ">"
    linktype = struct.unpack_from(e + "I", blob, 20)[0]
    off, frames = 24, []
    n = len(blob)
    while off + 16 <= n:
        _, _, incl, _ = struct.unpack_from(e + "IIII", blob, off)
        off += 16
        if incl == 0 or off + incl > n:
            break
        frames.append(blob[off:off + incl])
        off += incl
    return linktype, frames


def _read_pcapng(blob: bytes) -> Tuple[int, List[bytes]]:
    off, n = 0, len(blob)
    e = "<"
    linktype = -1
    frames: List[bytes] = []
    iface_linktypes: List[int] = []
    while off + 12 <= n:
        btype = struct.unpack_from(e + "I", blob, off)[0]
        if btype == 0x0A0D0D0A:                       # Section Header Block
            bom = blob[off + 8:off + 12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack_from(e + "I", blob, off + 4)[0]
        if blen < 12 or off + blen > n:
            break
        body = blob[off + 8:off + blen - 4]
        if btype == 0x00000001:                       # Interface Description Block
            iface_linktypes.append(struct.unpack_from(e + "H", body, 0)[0])
        elif btype == 0x00000006:                     # Enhanced Packet Block
            iface_id, _, _, cap = struct.unpack_from(e + "IIII", body, 0)
            frames.append(body[20:20 + cap])
            if iface_id < len(iface_linktypes):
                linktype = iface_linktypes[iface_id]
        elif btype == 0x00000003:                     # Simple Packet Block
            orig = struct.unpack_from(e + "I", body, 0)[0]
            frames.append(body[4:4 + orig])
        off += blen
    if linktype < 0 and iface_linktypes:
        linktype = iface_linktypes[0]
    return linktype, frames


# --------------------------------------------------------------------------- #
# strip the link layer down to the 802.11 MAC frame
# --------------------------------------------------------------------------- #
def _dot11(frame: bytes, linktype: int) -> Optional[bytes]:
    if linktype == LINKTYPE_IEEE802_11:
        return frame
    if linktype == LINKTYPE_RADIOTAP:
        if len(frame) < 4:
            return None
        rtlen = struct.unpack_from("<H", frame, 2)[0]
        return frame[rtlen:] if rtlen <= len(frame) else None
    if linktype == LINKTYPE_PPI:
        if len(frame) < 8:
            return None
        ppilen = struct.unpack_from("<H", frame, 2)[0]
        return frame[ppilen:] if ppilen <= len(frame) else None
    return None


# --------------------------------------------------------------------------- #
# 802.11 parsing
# --------------------------------------------------------------------------- #
def _mac_header_len(fc0: int, fc1: int) -> int:
    ftype = (fc0 >> 2) & 0x3
    subtype = (fc0 >> 4) & 0xF
    n = 24
    if (fc1 & 0x03) == 0x03:          # ToDS and FromDS -> Addr4 present
        n += 6
    if ftype == 2 and (subtype & 0x08):   # QoS data
        n += 2
    if fc1 & 0x80:                    # Order bit -> HT Control (+4)
        n += 4
    return n


def _ssid_from_mgmt(body: bytes) -> Optional[bytes]:
    # management body: 12 fixed bytes (timestamp, interval, caps) then tagged params
    i = 12
    while i + 2 <= len(body):
        tag, tlen = body[i], body[i + 1]
        val = body[i + 2:i + 2 + tlen]
        if tag == 0:                 # SSID element
            return val if val and all(b != 0 for b in val[:1]) else val
        i += 2 + tlen
    return None


def _pmkid_from_keydata(keydata: bytes) -> Optional[bytes]:
    i = 0
    while i + 2 <= len(keydata):
        if keydata[i] == 0xDD:
            klen = keydata[i + 1]
            kde = keydata[i + 2:i + 2 + klen]
            if len(kde) >= 20 and kde[:3] == b"\x00\x0f\xac" and kde[3] == 0x04:
                return kde[4:20]
            i += 2 + klen
        else:
            break
    return None


def extract_handshakes(path: str, essid: Optional[str] = None) -> List[wifi.Handshake]:
    linktype, frames = read_frames(path)
    if linktype not in (LINKTYPE_IEEE802_11, LINKTYPE_RADIOTAP, LINKTYPE_PPI):
        raise ValueError(f"unsupported link type {linktype}; capture must be 802.11 "
                         "(radiotap) - a plain Ethernet/IP capture has no WiFi handshake")

    ssids: Dict[bytes, bytes] = {}
    # (ap, sta) -> {replay_counter -> set(ANonce)}   message 1 can repeat across retries
    anonces: Dict[Tuple[bytes, bytes], Dict[bytes, set]] = {}
    m2s: List[Tuple[Tuple[bytes, bytes], bytes, bytes, bytes, int]] = []  # (pair, replay, eapol, mic, keyver)
    pmkids: Dict[Tuple[bytes, bytes], bytes] = {}

    for frame in frames:
        d = _dot11(frame, linktype)
        if not d or len(d) < 24:
            continue
        fc0, fc1 = d[0], d[1]
        ftype = (fc0 >> 2) & 0x3
        subtype = (fc0 >> 4) & 0xF
        a1, a2, a3 = d[4:10], d[10:16], d[16:22]

        if ftype == 0 and subtype in (8, 5):           # Beacon / Probe Response
            name = _ssid_from_mgmt(d[24:])
            if name:
                ssids[a3] = name                        # a3 = BSSID
            continue
        if ftype != 2:
            continue

        hlen = _mac_header_len(fc0, fc1)
        payload = d[hlen:]
        if payload[:8] != LLC_SNAP_EAPOL or len(payload) < 8 + 95:
            continue
        x = payload[8:]                                 # 802.1X frame
        if len(x) < 4 or x[1] != 0x03:                  # EAPOL-Key
            continue
        elen = struct.unpack_from(">H", x, 2)[0]
        eapol = x[:4 + elen]
        if len(eapol) < wifi.MIC_OFFSET + 16 + 2:
            continue
        key_info = struct.unpack_from(">H", eapol, 5)[0]
        ack, mic, install = key_info & 0x80, key_info & 0x100, key_info & 0x40
        keyver = key_info & 0x07
        replay = eapol[9:17]                            # replay counter pairs M1 with its M2
        nonce = eapol[wifi.SNONCE_OFFSET:wifi.SNONCE_OFFSET + 32]

        to_ds, from_ds = fc1 & 0x01, fc1 & 0x02
        if from_ds:                 # AP -> STA
            ap, sta = a2, a1
        elif to_ds:                 # STA -> AP
            ap, sta = a1, a2
        else:
            ap, sta = a3, a2
        pair = (ap, sta)

        if ack and not mic:                             # message 1 (ANonce, maybe PMKID)
            anonces.setdefault(pair, {}).setdefault(replay, set()).add(nonce)
            pm = _pmkid_from_keydata(eapol[99:])
            if pm:
                pmkids[pair] = pm
        elif mic and not ack and not install:           # message 2 or message 4 (both: MIC set, ACK clear)
            got_mic = eapol[wifi.MIC_OFFSET:wifi.MIC_OFFSET + 16]
            if nonce != b"\x00" * 32 and got_mic != b"\x00" * 16:   # real M2 (M4 has a zero SNonce)
                m2s.append((pair, replay, eapol, got_mic, keyver if keyver in (1, 2) else 2))

    out: List[wifi.Handshake] = []
    seen = set()
    override = essid.encode() if essid else None

    # a capture often holds several join attempts; pair each M2 with the M1(s)
    # that share its replay counter, and emit every distinct pairing as a
    # candidate - the cracker verifies the MIC, so wrong pairings simply never match
    for pair, replay, eapol, mic, keyver in m2s:
        ap, sta = pair
        name = override or ssids.get(ap)
        if not name:
            continue                                    # SSID is the PBKDF2 salt - cannot crack without it
        for anonce in anonces.get(pair, {}).get(replay, ()):
            key = (ap, sta, anonce, eapol)
            if key in seen or len(seen) >= 256:
                continue
            seen.add(key)
            out.append(wifi.Handshake("eapol", name, ap, sta, mic, anonce, eapol, keyver))

    eapol_pairs = {(h.mac_ap, h.mac_client) for h in out}
    for pair, pm in pmkids.items():
        if pair in eapol_pairs:
            continue
        ap, sta = pair
        name = override or ssids.get(ap)
        if name:
            out.append(wifi.Handshake("pmkid", name, ap, sta, pm))

    if not out:
        # would these be crackable if only the network name were known?
        has_pair = any(replay in anonces.get(pair, {}) for pair, replay, _, _, _ in m2s)
        candidates = [p for p, _, _, _, _ in m2s] + list(pmkids)
        if (has_pair or pmkids) and not override and not any(ssids.get(ap) for ap, _ in candidates):
            raise ValueError("found a handshake but no SSID in the capture - "
                             "pass the network name, or include a beacon frame")
        raise ValueError("no complete WPA/WPA2 handshake found in that capture")
    return out


def missing_ssid(path: str) -> bool:
    """True if the capture has a usable handshake but no beacon naming the network,
    so the caller should ask the user for the SSID."""
    try:
        extract_handshakes(path)
        return False
    except ValueError as e:
        return "no SSID" in str(e)

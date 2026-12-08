import os
import socket
import struct

import pytest
import threading

from cryptography.exceptions import InvalidTag

from mimic import keys as K
from mimic import protocol as P
from mimic.crypto_layers import AESLayer
from mimic.relay import shannon_entropy

SAMPLES = [b"", b"A", b"HELLO WORLD", bytes(range(256)), os.urandom(5000)]


def test_aes_roundtrip_and_tamper():
    aes = AESLayer(os.urandom(32))
    n = os.urandom(12)
    ct = aes.encrypt(b"secret voice", n, b"hdr")
    assert aes.decrypt(ct, n, b"hdr") == b"secret voice"
    bad = bytearray(ct); bad[0] ^= 1
    with pytest.raises(InvalidTag):
        aes.decrypt(bytes(bad), n, b"hdr")
    with pytest.raises(InvalidTag):
        aes.decrypt(ct, n, b"other-hdr")


def test_aes_wrong_key_size():
    with pytest.raises(ValueError):
        AESLayer(b"short")


def test_aes_ciphertext_looks_random():
    aes = AESLayer(os.urandom(32))
    ct = aes.encrypt(bytes(20000), os.urandom(12))
    assert shannon_entropy(ct) > 7.9


def test_session_master_depends_on_passphrase_and_salt():
    salt = os.urandom(32)
    m = K.session_master("blue river 42 tiger", salt, iterations=1000)
    assert m == K.session_master("blue river 42 tiger", salt, iterations=1000) and len(m) == 32
    assert m != K.session_master("blue river 42 tigeR", salt, iterations=1000)
    assert m != K.session_master("blue river 42 tiger", os.urandom(32), iterations=1000)
    with pytest.raises(ValueError):
        K.session_master("", salt)


def test_proof_hmac():
    key, t = os.urandom(32), os.urandom(32)
    p = K.proof(key, b"I", t)
    assert K.check_proof(key, b"I", t, p)
    assert not K.check_proof(key, b"R", t, p)
    assert not K.check_proof(os.urandom(32), b"I", t, p)
    assert not K.check_proof(key, b"I", os.urandom(32), p)


def test_derive_layer_keys_deterministic_and_valid():
    s = os.urandom(32)
    a, b = K.derive_layer_keys(s, b"ctx"), K.derive_layer_keys(s, b"ctx")
    assert a == b and len(a.aes) == 32
    assert K.derive_layer_keys(s, b"other").aes != a.aes


def test_passphrase_warning():
    assert K.passphrase_warning("short")
    assert K.passphrase_warning("correct horse battery staple") == ""


def test_brute_force_recovers_weak_pin():
    from mimic.analysis import brute_force_passphrase, pin_candidates
    name_i, name_r = "alice", "bob"
    ni, nr = os.urandom(16), os.urandom(16)
    akey, transcript, lk = P.recompute_session("7391", name_i, name_r, ni, nr)
    proof_r = K.proof(akey, b"R", transcript)
    r = brute_force_passphrase(name_i, name_r, ni, nr, proof_r)
    assert r["success"] and r["passphrase"] == "7391" and r["aes_key"] == lk.aes
    ak2, t2, _ = P.recompute_session("correct horse battery staple", name_i, name_r, ni, nr)
    pr2 = K.proof(ak2, b"R", t2)
    assert not brute_force_passphrase(name_i, name_r, ni, nr, pr2,
                                      candidates=pin_candidates(4))["success"]


def _handshake(pass_i, pass_r):
    a, b = socket.socketpair()
    out = {}

    def resp():
        try:
            out["r"] = P.handshake_responder(b, pass_r, "bob")
        except Exception as e:
            out["r"] = e
    t = threading.Thread(target=resp)
    t.start()
    try:
        out["i"] = P.handshake_initiator(a, pass_i, "alice")
    except Exception as e:
        out["i"] = e
        a.close()
    t.join(10)
    return out["i"], out["r"]


def test_handshake_same_passphrase_gives_same_fresh_keys():
    i, r = _handshake("correct horse battery staple", "correct horse battery staple")
    assert i.layer_keys == r.layer_keys and i.peer_name == "bob" and r.peer_name == "alice"
    i2, r2 = _handshake("correct horse battery staple", "correct horse battery staple")
    assert i2.layer_keys.aes != i.layer_keys.aes
    i.send(b"hello"); assert r.recv() == b"hello"
    for c in (i, r, i2, r2):
        c.close()


def test_handshake_wrong_passphrase_rejected_on_both_sides():
    i, r = _handshake("correct horse battery staple", "wrong horse battery staple")
    assert isinstance(i, P.SecurityError) and "passphrase" in str(i)
    assert isinstance(r, P.SecurityError) and "passphrase" in str(r)


def test_frame_roundtrip():
    a, b = socket.socketpair()
    P.send_frame(a, P.T_DATA, b"xyz")
    assert P.recv_frame(b) == (P.T_DATA, b"xyz")
    a.close(); b.close()


def test_parse_frames_partial():
    a, b = socket.socketpair()
    raw = bytearray()
    for i in range(3):
        raw += (4).to_bytes(4, "big") + bytes([P.T_DATA]) + bytes([i] * 3)
    buf = bytearray(raw[:10])
    got = list(P.parse_frames(buf))
    assert len(got) == 1 and len(buf) == 2
    buf += raw[10:]
    assert [p for _, p, _ in P.parse_frames(buf)] == [bytes([1] * 3), bytes([2] * 3)]
    a.close(); b.close()


def test_splice_voice_rearranges_sender_audio():
    from mimic.analysis import splice_voice
    import numpy as np
    seg = lambda v, n: np.full(n, v, dtype="<i2")
    sil = seg(0, 3200)
    a = np.concatenate([seg(1000, 4800), sil, seg(2000, 4800), sil, seg(3000, 4800)])
    out = splice_voice(a.astype("<i2").tobytes(), 16000)
    o = np.frombuffer(out, dtype="<i2")
    assert o[np.argmax(o != 0)] == 3000
    assert {1000, 2000, 3000}.issubset(set(o.tolist()))
    assert set(o.tolist()).issubset({0, 1000, 2000, 3000})


def test_mix_pcm_sums_call_directions():
    import struct
    from mimic.audio import _mix_pcm
    a = struct.pack("<4h", 100, 200, 300, 400)
    b = struct.pack("<4h", 50, 50, 50, 50)
    assert struct.unpack("<4h", _mix_pcm([a, b], len(a))) == (150, 250, 350, 450)
    assert _mix_pcm([a], len(a)) == a
    hi = struct.pack("<2h", 30000, -30000)
    assert struct.unpack("<2h", _mix_pcm([hi, hi], len(hi))) == (32767, -32768)
    assert _mix_pcm([], 8) == b"\x00" * 8


def test_stream_player_soft_underrun_keeps_playing():
    # A live call delivers audio in small bursts. A dropped/late packet must cost
    # only the few ms that were missing, not a whole cushion of silence - that
    # cushion-length gap on every slip was the audible "cutting" while talking.
    from mimic.audio import StreamPlayer
    # 2 bytes/ms: target = 20 B (10 ms), stall = 60 B (30 ms). need = 10 B/call.
    p = StreamPlayer(sample_rate=1000, channels=1, max_delay_ms=1000,
                     target_ms=10, stall_ms=30)

    def cb(need=10):
        out = bytearray(need)
        p._cb(out, need // 2, None, None)
        return bytes(out)

    # Below the cushion: stays silent, not yet playing.
    p.feed(b"\x01" * 10)
    assert cb() == b"\x00" * 10
    assert p._playing.get(0) is not True
    # Cushion reached: playback starts and drains in order.
    p.feed(b"\x02" * 10)
    assert cb() == b"\x01" * 10
    assert p._playing.get(0) is True
    assert cb() == b"\x02" * 10          # buffer now empty, exactly drained
    # One late packet: a single block of silence, but playback is NOT re-armed...
    assert cb() == b"\x00" * 10
    assert p._playing.get(0) is True
    # ...so the next packet plays at once (old code re-buffered a full cushion here).
    p.feed(b"\x03" * 10)
    assert cb() == b"\x03" * 10
    # A sustained silence (>= stall) does re-arm the cushion.
    for _ in range(6):                   # 6 * 10 B = 60 B >= stall
        assert cb() == b"\x00" * 10
    assert p._playing.get(0) is False
    p.feed(b"\x04" * 10)                 # below cushion again -> still silent
    assert cb() == b"\x00" * 10
    p.feed(b"\x04" * 10)                 # cushion refilled -> plays
    assert cb() == b"\x04" * 10


# ---- WPA2 WiFi cracking ----------------------------------------------------

def test_wifi_pmk_ieee_vectors():
    from mimic import wifi
    assert wifi.pmk("password", b"IEEE").hex() == \
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
    assert wifi.pmk("ThisIsAPassword", b"ThisIsASSID").hex() == \
        "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"


def test_wifi_22000_roundtrip_and_check():
    from mimic import wifi
    import os
    data = os.path.join(os.path.dirname(wifi.__file__), "data")
    for fn in ("sample_handshake.22000", "sample_pmkid.22000"):
        hs = wifi.load_22000(os.path.join(data, fn))[0]
        assert wifi.parse_22000(wifi.to_22000(hs)).target == hs.target
        assert wifi.check(hs, "sunshine")          # the sample's real password
        assert not wifi.check(hs, "password")
        assert not wifi.check(hs, "short")         # < 8 chars rejected outright


def test_wifi_parse_rejects_wpa3():
    from mimic import wifi
    import pytest
    with pytest.raises(ValueError):
        wifi.parse_22000("WPA*02*" + "aa" * 16 + "*" + "bb" * 6 + "*" + "cc" * 6 +
                         "*4d696d6963*" + "dd" * 32 + "*" + "00" * 97 + "*00")


def test_wifi_cracker_finds_and_misses(tmp_path):
    from mimic import wifi
    import os
    hs = wifi.load_22000(os.path.join(os.path.dirname(wifi.__file__), "data",
                                      "sample_handshake.22000"))[0]
    good = tmp_path / "w.txt"
    good.write_text("aaaaaaaa\npassword\nsunshine\nextra123\n")
    c = wifi.WifiCracker(hs, wifi.iter_wordlist(str(good)), 4)
    c.run()
    assert c.found == "sunshine" and c.done and c.tries == 3

    bad = tmp_path / "b.txt"
    bad.write_text("aaaaaaaa\nbbbbbbbb\n")
    c2 = wifi.WifiCracker(hs, wifi.iter_wordlist(str(bad)), 2)
    c2.run()
    assert c2.found is None and c2.done


# --------------------------------------------------------------------------- #
# pcap/pcapng capture -> handshake extraction (the in-app hcxtools replacement)
# --------------------------------------------------------------------------- #
_WIFI_PW, _WIFI_SSID = "sunshine", b"Mimic-Lab"
_WIFI_AP = bytes.fromhex("02aabbccdd01")
_WIFI_STA = bytes.fromhex("02112233aa99")
_WIFI_ANONCE = bytes(range(32))
_WIFI_SNONCE = bytes(range(100, 132))


def _eapol_key(key_info, nonce, keydata=b"", mic=b"\x00" * 16, replay=0):
    """A minimal 802.1X EAPOL-Key frame (SNonce at 17, MIC at 81 as the parser expects)."""
    desc = (bytes([2]) + struct.pack(">H", key_info) + struct.pack(">H", 16) + struct.pack(">Q", replay)
            + nonce + b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8 + mic
            + struct.pack(">H", len(keydata)) + keydata)
    return bytes([2, 3]) + struct.pack(">H", len(desc)) + desc


def _dot11_eapol(ap_to_sta, eapol):
    fc1 = 0x02 if ap_to_sta else 0x01            # FromDS (AP->STA) or ToDS (STA->AP)
    a1, a2, a3 = (_WIFI_STA, _WIFI_AP, _WIFI_AP) if ap_to_sta else (_WIFI_AP, _WIFI_STA, _WIFI_AP)
    from mimic import pcap
    return bytes([0x08, fc1]) + b"\x00\x00" + a1 + a2 + a3 + b"\x00\x00" + pcap.LLC_SNAP_EAPOL + eapol


def _beacon(ssid):
    return (bytes([0x80, 0x00]) + b"\x00\x00" + b"\xff" * 6 + _WIFI_AP + _WIFI_AP + b"\x00\x00"
            + b"\x00" * 8 + b"\x64\x00\x01\x04" + bytes([0, len(ssid)]) + ssid)


def _write_pcap(path, frames, linktype):
    with open(path, "wb") as f:                  # classic little-endian libpcap
        f.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr)


def _write_pcapng(path, frames, linktype):
    out = bytearray()
    out += struct.pack("<III", 0x0A0D0D0A, 28, 0x1A2B3C4D) + struct.pack("<HHq", 1, 0, -1) + struct.pack("<I", 28)
    out += struct.pack("<II", 1, 20) + struct.pack("<HHI", linktype, 0, 65535) + struct.pack("<I", 20)
    for fr in frames:
        data = fr + b"\x00" * ((-len(fr)) % 4)
        blen = 32 + len(data)
        out += struct.pack("<IIIIII", 6, blen, 0, 0, 0, len(fr)) + struct.pack("<I", len(fr)) + data + struct.pack("<I", blen)
    with open(path, "wb") as f:
        f.write(bytes(out))


def _radiotap(frame):
    return b"\x00\x00\x08\x00\x00\x00\x00\x00" + frame   # 8-byte radiotap header, no fields


def _handshake_frames(with_pmkid=False):
    """A genuine 4-way handshake: real PMK/PTK/MIC so wifi.check() verifies it."""
    from mimic import wifi
    pmk = wifi.pmk(_WIFI_PW, _WIFI_SSID)
    kck = wifi.ptk(pmk, _WIFI_AP, _WIFI_STA, _WIFI_ANONCE, _WIFI_SNONCE)[:16]
    mic = wifi.eapol_mic(kck, _eapol_key(0x010a, _WIFI_SNONCE), 2)
    m2 = _eapol_key(0x010a, _WIFI_SNONCE, mic=mic)          # MIC set, ACK clear (on the wire)
    keydata = b""
    if with_pmkid:
        keydata = bytes([0xDD, 0x14, 0, 0x0f, 0xac, 0x04]) + wifi.pmkid(pmk, _WIFI_AP, _WIFI_STA)
    m1 = _eapol_key(0x008a, _WIFI_ANONCE, keydata=keydata)  # ACK set, MIC clear
    return m1, m2


def test_pcap_extract_radiotap_pcap(tmp_path):
    from mimic import wifi, pcap
    m1, m2 = _handshake_frames()
    p = str(tmp_path / "cap.pcap")
    _write_pcap(p, [_radiotap(f) for f in (_beacon(_WIFI_SSID), _dot11_eapol(True, m1), _dot11_eapol(False, m2))],
                pcap.LINKTYPE_RADIOTAP)
    hs = pcap.extract_handshakes(p)
    assert len(hs) == 1 and hs[0].kind == "eapol" and hs[0].ssid == "Mimic-Lab"
    assert wifi.check(hs[0], "sunshine") and not wifi.check(hs[0], "password")


def test_pcap_extract_bare_80211_pcapng(tmp_path):
    from mimic import wifi, pcap
    m1, m2 = _handshake_frames()
    p = str(tmp_path / "cap.pcapng")
    _write_pcapng(p, [_beacon(_WIFI_SSID), _dot11_eapol(True, m1), _dot11_eapol(False, m2)],
                  pcap.LINKTYPE_IEEE802_11)
    hs = pcap.extract_handshakes(p)
    assert len(hs) == 1 and hs[0].kind == "eapol"
    assert wifi.check(hs[0], "sunshine") and not wifi.check(hs[0], "password")


def test_pcap_pmkid_only_needs_ssid(tmp_path):
    from mimic import wifi, pcap
    m1, _ = _handshake_frames(with_pmkid=True)
    p = str(tmp_path / "pmkid.pcap")
    _write_pcap(p, [_radiotap(_dot11_eapol(True, m1))], pcap.LINKTYPE_RADIOTAP)  # no beacon, no M2
    assert pcap.missing_ssid(p)                                   # caller must prompt for the name
    with pytest.raises(ValueError):
        pcap.extract_handshakes(p)                                # no SSID -> cannot crack
    hs = pcap.extract_handshakes(p, essid="Mimic-Lab")            # name supplied
    assert len(hs) == 1 and hs[0].kind == "pmkid"
    assert wifi.check(hs[0], "sunshine") and not wifi.check(hs[0], "password")


def test_pcap_eapol_supersedes_pmkid(tmp_path):
    from mimic import pcap
    m1, m2 = _handshake_frames(with_pmkid=True)                   # M1 carries a PMKID too
    p = str(tmp_path / "both.pcap")
    _write_pcap(p, [_radiotap(f) for f in (_beacon(_WIFI_SSID), _dot11_eapol(True, m1), _dot11_eapol(False, m2))],
                pcap.LINKTYPE_RADIOTAP)
    hs = pcap.extract_handshakes(p)                               # one handshake, not two
    assert [h.kind for h in hs] == ["eapol"]


def test_pcap_rejects_non_80211(tmp_path):
    from mimic import pcap
    p = str(tmp_path / "eth.pcap")
    _write_pcap(p, [b"\x00" * 60], pcap.LINKTYPE_ETHERNET)
    with pytest.raises(ValueError):
        pcap.extract_handshakes(p)


def test_pcap_extracted_handshake_roundtrips_22000(tmp_path):
    from mimic import wifi, pcap
    m1, m2 = _handshake_frames()
    p = str(tmp_path / "cap.pcap")
    _write_pcap(p, [_radiotap(f) for f in (_beacon(_WIFI_SSID), _dot11_eapol(True, m1), _dot11_eapol(False, m2))],
                pcap.LINKTYPE_RADIOTAP)
    hs = pcap.extract_handshakes(p)[0]
    assert wifi.check(wifi.parse_22000(wifi.to_22000(hs)), "sunshine")


def test_pcap_pairs_by_replay_and_ignores_message4(tmp_path):
    """A real capture has several join attempts + a message 4; the parser must pair
    M1/M2 by replay counter, drop the zero-SNonce M4, and the cracker must try every
    pairing. (This is exactly the ASA iPhone capture that first broke.)"""
    from mimic import wifi, pcap
    pmk = wifi.pmk(_WIFI_PW, _WIFI_SSID)
    an2, sn2 = bytes(range(32)), bytes(range(100, 132))
    kck = wifi.ptk(pmk, _WIFI_AP, _WIFI_STA, an2, sn2)[:16]
    mic2 = wifi.eapol_mic(kck, _eapol_key(0x010a, sn2, replay=2), 2)

    m1_ok = _eapol_key(0x008a, an2, replay=2)                               # correct M1
    m2_ok = _eapol_key(0x010a, sn2, mic=mic2, replay=2)                     # correct M2
    m1_bad = _eapol_key(0x008a, bytes(range(32, 64)), replay=1)            # earlier attempt
    m2_bad = _eapol_key(0x010a, bytes(range(64, 96)), mic=b"\x11" * 16, replay=1)
    m4 = _eapol_key(0x010a, b"\x00" * 32, mic=b"\x22" * 16, replay=2)      # message 4: zero SNonce

    # order so a naive "last M1 + last M2-looking frame" would glue m1_bad to the M4 and fail
    frames = [_beacon(_WIFI_SSID),
              _dot11_eapol(True, m1_ok), _dot11_eapol(False, m2_ok),
              _dot11_eapol(True, m1_bad), _dot11_eapol(False, m2_bad),
              _dot11_eapol(False, m4)]
    p = str(tmp_path / "multi.pcap")
    _write_pcap(p, [_radiotap(f) for f in frames], pcap.LINKTYPE_RADIOTAP)

    hs = pcap.extract_handshakes(p)
    assert len(hs) == 2                                                    # two real pairings, M4 excluded
    assert all(h.eapol[wifi.SNONCE_OFFSET:wifi.SNONCE_OFFSET + 32] != b"\x00" * 32 for h in hs)

    wl = tmp_path / "w.txt"
    wl.write_text("aaaaaaaa\nwrongword\nsunshine\n")
    c = wifi.WifiCracker(hs, wifi.iter_wordlist(str(wl)), 3)               # a list of handshakes
    c.run()
    assert c.found == "sunshine"                                          # found via the correct pairing


# --------------------------------------------------------------------------- #
# network device discovery (the post-crack recon tab)
# --------------------------------------------------------------------------- #
def test_netscan_mac_helpers():
    from mimic import netscan
    assert netscan._norm_mac("e8:f4:8:db:10:eb") == "e8:f4:08:db:10:eb"   # macOS strips leading zeros
    assert netscan._norm_mac("1:0:5e:0:0:fb") == "01:00:5e:00:00:fb"
    assert netscan._norm_mac("nope") == ""
    assert netscan.is_random_mac("a2:61:53:8c:87:ab")                     # locally administered (0x02)
    assert netscan.is_random_mac("be:9f:58:24:db:64")
    assert not netscan.is_random_mac("e8:f4:08:db:10:eb")                 # globally unique OUI
    assert netscan.vendor_of("08:00:27:11:22:33") == "VirtualBox"
    assert netscan.vendor_of("e8:f4:08:db:10:eb") == ""


def test_netscan_subnet():
    import ipaddress
    from mimic import netscan
    assert netscan.subnet_of("172.20.10.2", "255.255.255.240") == ipaddress.ip_network("172.20.10.0/28")
    assert netscan.subnet_of("192.168.1.5", None) == ipaddress.ip_network("192.168.1.0/24")
    assert netscan.subnet_of("10.0.0.9", "255.255.0.0") == ipaddress.ip_network("10.0.0.0/24")  # wide mask capped


def test_netscan_arp_parse(monkeypatch):
    from mimic import netscan
    out = ("? (172.20.10.1) at be:9f:58:24:db:64 on en0 ifscope [ethernet]\n"
           "? (172.20.10.13) at e8:f4:8:db:10:eb on en0 ifscope [ethernet]\n"
           "? (172.20.10.15) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"      # broadcast -> dropped
           "? (172.20.10.9) at (incomplete) on en0 ifscope [ethernet]\n")           # incomplete -> dropped
    monkeypatch.setattr(netscan, "_run", lambda cmd, timeout=4.0: out if cmd[:2] == ["arp", "-an"] else "")
    assert netscan.arp_table() == {"172.20.10.1": "be:9f:58:24:db:64",
                                   "172.20.10.13": "e8:f4:08:db:10:eb"}


def test_netscan_scan_builds_devices(monkeypatch):
    from mimic import netscan
    arp = ("? (172.20.10.1) at be:9f:58:24:db:64 on en0 ifscope [ethernet]\n"
           "? (172.20.10.2) at a2:61:53:8c:87:ab on en0 ifscope [ethernet]\n"
           "? (172.20.10.13) at e8:f4:8:db:10:eb on en0 ifscope [ethernet]\n")

    def fake_run(cmd, timeout=4.0):
        if cmd[:2] == ["arp", "-an"]:
            return arp
        if cmd[:2] == ["ipconfig", "getifaddr"]:
            return "172.20.10.2\n"
        if cmd[:3] == ["ipconfig", "getoption", "en0"]:
            return "255.255.255.240\n"
        if cmd[0] == "route":
            return "   gateway: 172.20.10.1\n"
        return ""

    monkeypatch.setattr(netscan, "_run", fake_run)
    monkeypatch.setattr(netscan, "_ping", lambda ip: False)                # no real pings
    monkeypatch.setattr(netscan, "_probe_ports", lambda ip: (False, []))   # no real connects
    monkeypatch.setattr(netscan, "netbios_name", lambda ip: "")
    monkeypatch.setattr(netscan, "resolve_name", lambda ip: "")
    devs = netscan.NetScanner("en0", ssid="ASA-Lab").run()
    by_ip = {d.ip: d for d in devs}
    assert set(by_ip) == {"172.20.10.1", "172.20.10.2", "172.20.10.13"}
    assert devs[0].ip == "172.20.10.1"                                     # sorted by IP
    assert by_ip["172.20.10.2"].name == "this device"
    assert by_ip["172.20.10.1"].name == "gateway · ASA-Lab"
    assert by_ip["172.20.10.13"].name == "unknown device"


def test_netscan_masked_arp_falls_back_to_probing(monkeypatch):
    # macOS Local Network privacy: empty ARP table, our MAC reads 02:00:00:00:00:00
    from mimic import netscan

    def fake_run(cmd, timeout=4.0):
        if cmd[:2] == ["ipconfig", "getifaddr"]:
            return "172.20.10.2\n"
        if cmd[:3] == ["ipconfig", "getoption", "en0"]:
            return "255.255.255.240\n"
        if cmd[0] == "route":
            return "   gateway: 172.20.10.1\n"
        if cmd[0] == "ifconfig":
            return "\tether 02:00:00:00:00:00\n"
        return ""                                                          # arp -an: hidden

    probes = {"172.20.10.1": (True, [62078]), "172.20.10.9": (True, [445, 135])}
    monkeypatch.setattr(netscan, "_run", fake_run)
    monkeypatch.setattr(netscan, "_ping", lambda ip: ip == "172.20.10.1")
    monkeypatch.setattr(netscan, "_probe_ports", lambda ip: probes.get(ip, (False, [])))
    monkeypatch.setattr(netscan, "netbios_name", lambda ip: "DESKTOP-PC" if ip == "172.20.10.13" else "")
    monkeypatch.setattr(netscan, "resolve_name", lambda ip: "")
    s = netscan.NetScanner("en0", ssid="ASA-Lab")
    by_ip = {d.ip: d for d in s.run()}
    assert s.masked
    assert set(by_ip) == {"172.20.10.1", "172.20.10.2", "172.20.10.9", "172.20.10.13"}
    assert by_ip["172.20.10.13"].name == "DESKTOP-PC · Windows PC"         # NetBIOS-only host
    assert by_ip["172.20.10.1"].name == "gateway · ASA-Lab · iPhone / iPad"
    assert by_ip["172.20.10.9"].name == "Windows PC"
    assert by_ip["172.20.10.2"].name == "this device" and by_ip["172.20.10.2"].mac == ""


def test_netscan_kind_from_ports():
    from mimic import netscan
    assert netscan.kind_from_ports([62078]) == "iPhone / iPad"
    assert netscan.kind_from_ports([445]) == "Windows / file sharing"
    assert netscan.kind_from_ports([]) == ""


def test_netscan_scan_reports_when_offline(monkeypatch):
    from mimic import netscan
    monkeypatch.setattr(netscan, "_run", lambda cmd, timeout=4.0: "")      # no interface address
    s = netscan.NetScanner("en0")
    assert s.run() == [] and s.error and s.done


def test_netscan_dns_name_follows_compression():
    from mimic import netscan
    # "ASAs-iPhone.local" at 0, then a pointer back to it at 19
    data = b"\x0bASAs-iPhone\x05local\x00" + b"\xc0\x00"
    assert netscan._dns_name(data, 0) == "ASAs-iPhone.local"
    assert netscan._dns_name(data, 19) == "ASAs-iPhone.local"

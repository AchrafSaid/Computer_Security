import os
import socket

import pytest
import threading

from cryptography.exceptions import InvalidTag

from securevoice import keys as K
from securevoice import protocol as P
from securevoice.crypto_layers import AESLayer
from securevoice.relay import shannon_entropy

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
    from securevoice.analysis import brute_force_passphrase, pin_candidates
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
    from securevoice.analysis import splice_voice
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
    from securevoice.audio import _mix_pcm
    a = struct.pack("<4h", 100, 200, 300, 400)
    b = struct.pack("<4h", 50, 50, 50, 50)
    assert struct.unpack("<4h", _mix_pcm([a, b], len(a))) == (150, 250, 350, 450)
    assert _mix_pcm([a], len(a)) == a
    hi = struct.pack("<2h", 30000, -30000)
    assert struct.unpack("<2h", _mix_pcm([hi, hi], len(hi))) == (32767, -32768)
    assert _mix_pcm([], 8) == b"\x00" * 8

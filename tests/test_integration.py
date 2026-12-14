import math
import struct
import threading
import time

import pytest

from mimic.peer import Peer
from mimic.relay import InspectionRelay

RATE = 16000


def tone(seconds: float, freq: float) -> bytes:
    n = int(RATE * seconds)
    return b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * freq * i / RATE)))
                    for i in range(n))


PASS = "correct horse battery staple"


@pytest.fixture(scope="module")
def ids():
    return PASS, PASS


class Harness:
    def __init__(self):
        self.voices, self.closed, self.logs = [], [], []
        self.got = threading.Event()
        self.ended = threading.Event()

    def peer(self, passphrase, name):
        def on_voice(m):
            self.voices.append(m); self.got.set()

        def on_closed(e):
            self.closed.append(e); self.ended.set()
        return Peer(passphrase, name, on_voice=on_voice, on_log=self.logs.append, on_closed=on_closed)


def start_dest(dest, port=0):
    ready = threading.Event()
    errs = []

    def run():
        try:
            dest.listen_and_accept(port, host="127.0.0.1", timeout=10, ready=ready)
        except Exception as e:
            errs.append(e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    ready.wait(5)
    return dest._listener.getsockname()[1], t, errs


def wait_for(pred, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_direct_full_duplex(ids):
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(ids[0], "alice"), hd.peer(ids[1], "bob")
    port, t, _ = start_dest(dst)
    src.connect("127.0.0.1", port)
    t.join(5)
    a, b = tone(2.0, 440), tone(1.5, 660)
    th = threading.Thread(target=src.send_voice, args=(a, RATE))
    th.start(); dst.send_voice(b, RATE); th.join()
    assert wait_for(lambda: hd.voices and hs.voices)
    assert hd.voices[0].pcm == a and hs.voices[0].pcm == b
    assert hd.voices[0].sender == "alice" and abs(hd.voices[0].duration - 2.0) < 0.01
    src.close(); dst.close()


def test_one_minute_message(ids):
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(ids[0], "alice"), hd.peer(ids[1], "bob")
    port, t, _ = start_dest(dst)
    src.connect("127.0.0.1", port); t.join(5)
    pcm = tone(1.0, 300) * 60
    src.send_voice(pcm, RATE)
    assert wait_for(lambda: hd.voices, 30)
    assert hd.voices[0].pcm == pcm and abs(hd.voices[0].duration - 60) < 0.01
    src.close(); dst.close()


def test_wrong_passphrase_rejected(ids):
    hs, hd = Harness(), Harness()
    src, dst = hs.peer("a guessed passphrase!", "mallory"), hd.peer(ids[1], "bob")
    port, t, errs = start_dest(dst)
    with pytest.raises(Exception, match="passphrase"):
        src.connect("127.0.0.1", port)
    t.join(5)
    assert errs and "passphrase" in str(errs[0])
    assert dst.channel is None
    src.close(); dst.close()


def run_via_relay(ids, mode):
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(ids[0], "alice"), hd.peer(ids[1], "bob")
    dport, t, _ = start_dest(dst)
    logs = []
    relay = InspectionRelay(0, "127.0.0.1", dport, mode, capture_dir=None, on_log=logs.append)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    pcm = tone(3.0, 500)
    try:
        src.send_voice(pcm, RATE)
    except OSError:
        pass
    wait_for(lambda: hd.voices or hd.ended.is_set(), 10)
    src.close(); dst.close()
    return hd, pcm, logs


def test_relay_observe_passes_through(ids):
    hd, pcm, logs = run_via_relay(ids, "passive")
    assert hd.voices and hd.voices[0].pcm == pcm
    assert any("entropy=" in l for l in logs)


def test_relay_hears_noise_not_speech(ids):
    import numpy as np
    from mimic.relay import InspectionRelay, shannon_entropy
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(ids[0], "alice"), hd.peer(ids[1], "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    pcm = tone(3.0, 440)
    src.send_voice(pcm, RATE)
    assert wait_for(lambda: hd.voices)
    src.close(); dst.close()
    assert wait_for(lambda: relay.done.is_set(), 5)

    heard = [m for m in relay.intercepted if m.direction == "A->B"]
    assert len(heard) == 1
    m = heard[0]
    assert abs(m.seconds() - 3.0) < 0.2
    assert shannon_entropy(bytes(m.data)) > 7.99
    orig = np.frombuffer(pcm, dtype="<i2").astype(float)
    noise = np.frombuffer(bytes(m.data[:len(pcm)]), dtype="<i2").astype(float)
    n = min(len(orig), len(noise))
    corr = abs(np.corrcoef(orig[:n], noise[:n])[0, 1])
    assert corr < 0.05


WEAK_PIN = "12345"


def test_relay_crack_recovers_original():
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    pcm = tone(2.0, 440)
    src.send_voice(pcm, RATE)
    assert wait_for(lambda: hd.voices)
    assert hd.voices[0].pcm == pcm
    src.close(); dst.close()
    assert wait_for(lambda: relay.done.is_set(), 8)
    recovered = relay.recover_all()
    assert relay.cracked_pin == WEAK_PIN
    assert recovered and recovered[0][1] == pcm


def test_relay_forge_injects_fake():
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    fake = tone(1.0, 880)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None,
                            on_log=lambda s: None, fake_pcm=fake, fake_rate=RATE)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    real = tone(2.0, 440)
    try:
        src.send_voice(real, RATE)
    except OSError:
        pass
    assert wait_for(lambda: hd.voices)
    got = hd.voices[0]
    assert got.pcm == fake and got.pcm != real
    assert got.sender == "alice"
    assert not any("SECURITY" in l for l in hd.logs)
    src.close(); dst.close()
    assert wait_for(lambda: relay.done.is_set(), 8)
    assert relay.cracked_pin == WEAK_PIN


def test_relay_crack_reassembles_split_bursts():
    from mimic.relay import Intercepted
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    pcm = tone(5.0, 440)
    src.send_voice(pcm, RATE)
    assert wait_for(lambda: hd.voices)
    src.close(); dst.close()
    assert wait_for(lambda: relay.done.is_set(), 8)
    frames = [f for m in relay.intercepted if m.direction == "A->B" for f in m.frames_data]
    assert len(frames) > 2
    scattered = []
    for fr in frames:
        piece = Intercepted("A->B")
        piece.frames_data = [fr]
        piece.data += fr[1]
        scattered.append(piece)
    relay.intercepted, relay.recovered = scattered, []
    recovered = relay.recover_all()
    assert any(p == pcm for _, p, _ in recovered), "full audio not reassembled from split bursts"


def test_relay_forge_live_inject():
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    real = tone(2.0, 440)

    def snd():
        try:
            src.send_voice(real, RATE)
        except OSError:
            pass
    threading.Thread(target=snd, daemon=True).start()
    assert wait_for(lambda: relay.source_transmitting, 8)
    fake = tone(1.0, 880)
    assert relay.inject_fake(fake, RATE)
    assert wait_for(lambda: hd.voices)
    assert hd.voices[0].pcm == fake and hd.voices[0].pcm != real
    assert not any("SECURITY" in l for l in hd.logs)
    src.close(); dst.close()


def _send_async(peer, pcm):
    def snd():
        try:
            peer.send_voice(pcm, RATE)
        except OSError:
            pass
    threading.Thread(target=snd, daemon=True).start()


def test_relay_forge_rearms_both_directions():
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)

    f1, f2, f3 = tone(0.5, 880), tone(0.5, 990), tone(0.5, 770)
    _send_async(src, tone(1.0, 440))
    assert wait_for(lambda: relay.source_transmitting, 8)
    assert relay.inject_fake(f1, RATE)
    assert wait_for(lambda: len(hd.voices) == 1, 8)
    assert wait_for(lambda: not relay.source_transmitting, 5)
    time.sleep(1.1)
    _send_async(dst, tone(1.0, 550))
    assert wait_for(lambda: relay.source_transmitting, 8)
    assert relay.inject_fake(f2, RATE)
    assert wait_for(lambda: len(hs.voices) == 1, 8)
    assert wait_for(lambda: not relay.source_transmitting, 5)
    time.sleep(1.1)
    _send_async(src, tone(1.0, 660))
    assert wait_for(lambda: relay.source_transmitting, 8)
    assert relay.inject_fake(f3, RATE)
    assert wait_for(lambda: len(hd.voices) == 2, 8)

    assert [m.pcm for m in hd.voices] == [f1, f3]
    assert [m.pcm for m in hs.voices] == [f2]
    assert relay.injections == 3
    assert not any("SECURITY" in l for l in hd.logs + hs.logs), "a forged message was rejected"
    src.close(); dst.close()


def test_relay_stop_then_observe_forwards():
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None,
                            on_log=lambda s: None, fake_pcm=tone(0.5, 880), fake_rate=RATE)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    _send_async(src, tone(1.0, 440))
    assert wait_for(lambda: hd.voices, 8)
    relay.stop()
    assert wait_for(lambda: relay.done.is_set(), 5)
    src.close(); dst.close()

    hs2, hd2 = Harness(), Harness()
    src2, dst2 = hs2.peer(WEAK_PIN, "alice"), hd2.peer(WEAK_PIN, "bob")
    dport2, t2, _ = start_dest(dst2)
    relay2 = InspectionRelay(0, "127.0.0.1", dport2, "passive", capture_dir=None, on_log=lambda s: None)
    ready2 = threading.Event()
    threading.Thread(target=relay2.serve_once, args=(ready2,), daemon=True).start()
    ready2.wait(5)
    src2.connect("127.0.0.1", relay2.listen_port); t2.join(5)
    msg = tone(1.0, 400)
    src2.send_voice(msg, RATE)
    assert wait_for(lambda: hd2.voices, 8)
    assert hd2.voices[0].pcm == msg
    assert not any("SECURITY" in l for l in hd2.logs)
    src2.close(); dst2.close()


def test_relay_crack_plays_latest_across_directions():
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)

    m1, m2, m3 = tone(1.0, 300), tone(1.0, 500), tone(1.0, 700)
    src.send_voice(m1, RATE)
    assert wait_for(lambda: len(hd.voices) == 1, 8)
    time.sleep(1.1)
    dst.send_voice(m2, RATE)
    assert wait_for(lambda: len(hs.voices) == 1, 8)
    time.sleep(1.1)
    src.send_voice(m3, RATE)
    assert wait_for(lambda: len(hd.voices) == 2, 8)
    src.close(); dst.close()
    assert wait_for(lambda: relay.done.is_set(), 8)

    recovered = relay.recover_all()
    assert recovered[-1][1] == m3, "decrypt returned a previous voice, not the latest"
    assert {pcm for _, pcm, _ in recovered} == {m1, m2, m3}


def test_relay_forge_senders_voice():
    import numpy as np
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    silence = b"\x00\x00" * 3200
    real = tone(0.4, 400) + silence + tone(0.4, 700) + silence + tone(0.4, 1000)

    def snd():
        try:
            src.send_voice(real, RATE)
        except OSError:
            pass
    threading.Thread(target=snd, daemon=True).start()
    assert wait_for(lambda: relay.source_transmitting, 8)
    assert wait_for(lambda: sum(len(m.data) for m in relay.intercepted) > 40000, 10)
    assert relay.inject_in_senders_voice()
    assert wait_for(lambda: hd.voices, 8)
    got = hd.voices[0].pcm
    assert got and got != real
    g = set(np.frombuffer(got, dtype="<i2").tolist())
    r = set(np.frombuffer(real, dtype="<i2").tolist())
    assert g.issubset(r | {0})
    assert not any("SECURITY" in l for l in hd.logs)
    assert relay.cracked_pin == WEAK_PIN
    src.close(); dst.close()


def test_udp_call_direct(ids):
    got = []
    hs = Harness()
    src = hs.peer(ids[0], "alice")
    dst = Peer(ids[1], "bob", on_stream=lambda b: got.append(b))
    port, t, _ = start_dest(dst)
    src.connect("127.0.0.1", port); t.join(5)
    dst.start_call()
    src.start_call()
    blocks = [bytes([i]) * 1600 for i in range(1, 6)]
    for b in blocks:
        src.send_stream_block(b)
        time.sleep(0.02)
    assert wait_for(lambda: len(got) == len(blocks), 8)
    assert got == blocks
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_udp_call_through_relay_mitm():
    got, udp_heard = [], []
    src = Peer(WEAK_PIN, "alice")
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: got.append(b))
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    relay.on_udp_audio = lambda d, pcm: udp_heard.append(pcm)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    assert relay._ensure_cracked() is not None
    dst.start_call()
    src.start_call()
    src.send_stream_block(b"\x01" * 1600)
    assert wait_for(lambda: relay._cracked, 8)
    blocks = [bytes([i]) * 1600 for i in range(2, 7)]
    for b in blocks:
        src.send_stream_block(b)
        time.sleep(0.03)
    assert wait_for(lambda: len(got) >= len(blocks) + 1, 8)
    assert wait_for(lambda: len(udp_heard) >= len(blocks), 8)
    joined = b"".join(udp_heard)
    for b in blocks:
        assert b in joined
    recovered = relay.recover_all()
    assert any("call" in d for d, p, r in recovered)
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_relay_crack_starts_from_handshake_alone():
    src = Peer(WEAK_PIN, "alice")
    dst = Peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 8), "relay never captured the handshake"
    assert relay._ensure_cracked() is not None, "relay could not crack from the handshake alone"
    assert relay.cracked_pin == WEAK_PIN
    src.close(); dst.close()


def test_relay_does_not_auto_crack():
    src = Peer(WEAK_PIN, "alice")
    dst = Peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    time.sleep(0.6)
    assert not relay._cracked and relay.aes_key is None, \
        "relay brute-forced the key without the user pressing Decrypt"
    assert relay._ensure_cracked() is not None
    assert relay.cracked_pin == WEAK_PIN
    src.close(); dst.close()


def test_decrypt_during_call_only_session():
    heard = []
    src = Peer(WEAK_PIN, "alice", on_stream=lambda b: None)
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: None)
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    relay.on_udp_audio = lambda d, pcm: heard.append(pcm)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    dst.start_call(); src.start_call()
    early = [bytes([i]) * 1600 for i in range(1, 4)]
    for b in early:
        src.send_stream_block(b); time.sleep(0.03)
    assert wait_for(lambda: len(relay._udp_pending) >= len(early), 8)
    assert not any(b in heard for b in early), "the MITM heard real voice before decrypting"

    recovered = relay.recover_all()          # the user presses Decrypt mid-call
    assert relay.cracked_pin == WEAK_PIN
    calls = [p for d, p, r in recovered if "call" in d]
    assert calls and all(b in calls[0] for b in early), "pre-crack call audio was not decrypted"

    late = bytes([9]) * 1600
    src.send_stream_block(late)
    assert wait_for(lambda: late in heard, 8), "live call did not decrypt after Decrypt"
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_relay_decrypt_prefers_message_sent_after_a_call():
    voices = []
    src = Peer(WEAK_PIN, "alice")
    dst = Peer(WEAK_PIN, "bob", on_voice=lambda m: voices.append(m), on_stream=lambda b: None)
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    assert relay._ensure_cracked() is not None

    dst.start_call(); src.start_call()
    for b in [bytes([i]) * 1600 for i in range(1, 5)]:
        src.send_stream_block(b); time.sleep(0.02)
    assert wait_for(lambda: relay._udp_audio.get("A->B"), 8)
    src.stop_call(); dst.stop_call()

    time.sleep(1.1)
    msg = tone(1.0, 440)
    src.send_voice(msg, RATE)
    assert wait_for(lambda: voices, 8)

    recovered = relay.recover_all()
    assert recovered, "nothing recovered"
    assert recovered[-1][1] == msg, "Decrypt replayed the old call instead of the new message"
    assert any("call" in d for d, p, r in recovered), "the earlier call recording was lost"
    src.close(); dst.close()


def test_relay_hears_both_call_directions():
    src = Peer(WEAK_PIN, "alice", on_stream=lambda b: None)
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: None)
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    assert relay._ensure_cracked() is not None
    dst.start_call(); src.start_call()
    for _ in range(3):
        src.send_stream_block(bytes([1]) * 1600); time.sleep(0.03)
    assert wait_for(lambda: relay._udp_audio.get("A->B"), 8)
    for _ in range(3):
        dst.send_stream_block(bytes([2]) * 1600); time.sleep(0.03)
    assert wait_for(lambda: relay._udp_audio.get("B->A"), 8), \
        "the MITM could not decrypt the destination's voice"
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_live_call_forge_takeover():
    got = []
    src = Peer(WEAK_PIN, "alice")
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: got.append(b))
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    assert relay._ensure_cracked() is not None
    dst.start_call(); src.start_call()
    src.send_stream_block(b"\x01" * 1600)
    assert wait_for(lambda: relay._cracked, 8)
    assert wait_for(lambda: len(got) >= 1, 8)
    relay.set_call_takeover(True)
    sender_block = b"\x02" * 1600
    for _ in range(3):
        src.send_stream_block(sender_block)
        time.sleep(0.03)
    attacker_block = b"\x07" * 1600
    assert relay.inject_call_block(attacker_block)
    assert relay.inject_call_block(attacker_block)
    assert wait_for(lambda: attacker_block in got, 8)
    assert sender_block not in got
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_live_call_takeover_to_sender():
    got_src = []
    src = Peer(WEAK_PIN, "alice", on_stream=lambda b: got_src.append(b))
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: None)
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    assert relay._ensure_cracked() is not None
    dst.start_call(); src.start_call()
    src.send_stream_block(b"\x01" * 1600)
    assert wait_for(lambda: relay._cracked, 8)
    assert wait_for(lambda: relay._src_udp_addr is not None, 8)
    relay.set_call_takeover(True, "sender")
    dst_block = b"\x02" * 1600
    for _ in range(3):
        dst.send_stream_block(dst_block)
        time.sleep(0.03)
    attacker_block = b"\x07" * 1600
    assert relay.inject_call_block(attacker_block)
    assert relay.inject_call_block(attacker_block)
    assert wait_for(lambda: attacker_block in got_src, 8), \
        "the sender never heard the man in the middle"
    assert dst_block not in got_src, "the real receiver's voice leaked to the sender during takeover"
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_relay_recovers_each_message_once_from_many_bursts():
    from mimic.relay import Intercepted
    hs, hd = Harness(), Harness()
    src, dst = hs.peer(WEAK_PIN, "alice"), hd.peer(WEAK_PIN, "bob")
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    m1 = tone(3.0, 300)
    m2 = tone(2.0, 600)
    src.send_voice(m1, RATE); assert wait_for(lambda: len(hd.voices) == 1)
    src.send_voice(m2, RATE); assert wait_for(lambda: len(hd.voices) == 2)
    src.close(); dst.close()
    assert wait_for(lambda: relay.done.is_set(), 8)
    frames = [f for m in relay.intercepted if m.direction == "A->B" for f in m.frames_data]
    scattered = []
    for fr in frames:
        p = Intercepted("A->B"); p.frames_data = [fr]; p.data += fr[1]; scattered.append(p)
    relay.intercepted, relay.recovered = scattered, []
    a2b = [p for d, p, r in relay.recover_all() if d == "A->B"]
    assert len(a2b) == 2, f"expected 2 messages, got {len(a2b)}"
    assert m1 in a2b and m2 in a2b


def test_passive_call_full_duplex_through_relay():
    """Passive mode: the relay forwards the live call both ways, so the sender and the
    receiver hear each other (the man in the middle only listens)."""
    got_src, got_dst = [], []
    src = Peer(WEAK_PIN, "alice", on_stream=lambda b: got_src.append(b))
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: got_dst.append(b))
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    dst.start_call(); src.start_call()
    from_src = b"\x01" * 1600
    from_dst = b"\x02" * 1600
    # the sender speaks first so the relay learns the sender's UDP address (the B->A target)
    src.send_stream_block(from_src)
    assert wait_for(lambda: relay._src_udp_addr is not None, 8)
    for _ in range(3):
        src.send_stream_block(from_src)
        dst.send_stream_block(from_dst)
        time.sleep(0.03)
    assert wait_for(lambda: from_src in got_dst, 8), "receiver never heard the sender in passive mode"
    assert wait_for(lambda: from_dst in got_src, 8), "sender never heard the receiver in passive mode"
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_live_call_takeover_cuts_both_directions():
    """Active takeover severs the real call completely: neither party hears the other,
    and only the man in the middle's injected voice reaches the chosen party (receiver)."""
    got_src, got_dst = [], []
    src = Peer(WEAK_PIN, "alice", on_stream=lambda b: got_src.append(b))
    dst = Peer(WEAK_PIN, "bob", on_stream=lambda b: got_dst.append(b))
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "active", capture_dir=None, on_log=lambda s: None)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    assert wait_for(lambda: relay._handshake_ready(), 5)
    assert relay._ensure_cracked() is not None
    dst.start_call(); src.start_call()
    src.send_stream_block(b"\x01" * 1600)
    assert wait_for(lambda: relay._cracked, 8)
    assert wait_for(lambda: relay._src_udp_addr is not None, 8)
    relay.set_call_takeover(True, "receiver")
    sender_block = b"\x02" * 1600
    recv_block = b"\x03" * 1600
    for _ in range(3):
        src.send_stream_block(sender_block)
        dst.send_stream_block(recv_block)
        time.sleep(0.03)
    attacker_block = b"\x07" * 1600
    assert relay.inject_call_block(attacker_block)
    assert relay.inject_call_block(attacker_block)
    assert wait_for(lambda: attacker_block in got_dst, 8), "the receiver never heard the man in the middle"
    assert sender_block not in got_dst, "the real sender's voice leaked to the receiver during takeover"
    assert recv_block not in got_src, "the real receiver's voice leaked to the sender during takeover"
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def _rms(pcm: bytes) -> float:
    import numpy as np
    x = np.frombuffer(pcm, dtype="<i2").astype(np.float64)
    return float(np.sqrt(np.mean(x * x))) if len(x) else 0.0


def test_call_noise_until_either_side_decrypts(ids):
    """Both sides start the call hearing only noise (the packets still encrypted); one
    Decrypt press on EITHER laptop makes both hear each other; pressing again goes back."""
    heard = {"alice": [], "bob": []}
    flips = {"alice": [], "bob": []}

    def make(name):
        return Peer(ids[0], name, on_log=lambda s: None,
                    on_stream=lambda b: heard[name].append(b),
                    on_decrypt=lambda on: flips[name].append(on))
    src, dst = make("alice"), make("bob")
    port, t, _ = start_dest(dst)
    src.connect("127.0.0.1", port); t.join(5)
    dst.start_call(decrypt=False)
    src.start_call(decrypt=False)
    voice_a, voice_b = tone(0.03, 440), tone(0.03, 660)      # one 30 ms call packet each

    def exchange():
        """alice and bob each send one packet; return (what bob heard, what alice heard)."""
        heard["alice"].clear(); heard["bob"].clear()
        src.send_stream_block(voice_a)
        assert wait_for(lambda: heard["bob"], 5)
        dst.send_stream_block(voice_b)            # bob replies to the address alice used
        assert wait_for(lambda: heard["alice"], 5)
        return heard["bob"][0], heard["alice"][0]

    for got, sent in zip(exchange(), (voice_a, voice_b)):
        assert len(got) == len(sent)                    # lasts exactly as long as the voice
        assert got != sent
        assert 3500 < _rms(got) < 6000                  # white noise at 1/4 scale, not a tone

    src.set_call_decrypt(True)                          # alice presses Decrypt...
    assert wait_for(lambda: flips["bob"] == [True], 5)  # ...and bob's laptop switches too
    assert dst.call_decrypt and flips["alice"] == []
    assert exchange() == (voice_a, voice_b)             # now they hear each other

    dst.set_call_decrypt(False)                         # bob presses it again: back to noise
    assert wait_for(lambda: flips["alice"] == [False], 5)
    bob_hears, alice_hears = exchange()
    assert bob_hears != voice_a and alice_hears != voice_b
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_call_decrypt_switch_crosses_the_relay():
    """Through the man in the middle, one Decrypt press still switches both peers - and it
    hands the relay nothing: without the cracked PIN it keeps hearing only noise."""
    heard_src, heard_dst, relay_heard, flips_src = [], [], [], []
    src = Peer(WEAK_PIN, "alice", on_log=lambda s: None, on_stream=heard_src.append,
               on_decrypt=flips_src.append)
    dst = Peer(WEAK_PIN, "bob", on_log=lambda s: None, on_stream=heard_dst.append)
    dport, t, _ = start_dest(dst)
    relay = InspectionRelay(0, "127.0.0.1", dport, "passive", capture_dir=None, on_log=lambda s: None)
    relay.on_udp_audio = lambda d, pcm: relay_heard.append(pcm)
    ready = threading.Event()
    threading.Thread(target=relay.serve_once, args=(ready,), daemon=True).start()
    ready.wait(5)
    src.connect("127.0.0.1", relay.listen_port); t.join(5)
    dst.start_call(decrypt=False); src.start_call(decrypt=False)
    voice = tone(0.03, 440)
    src.send_stream_block(voice)
    assert wait_for(lambda: heard_dst, 5) and heard_dst[0] != voice     # bob hears noise
    dst.send_stream_block(voice)
    assert wait_for(lambda: heard_src, 5)

    dst.set_call_decrypt(True)                          # the receiver presses Decrypt
    assert wait_for(lambda: flips_src == [True], 5)     # the sender switched, via the relay
    heard_dst.clear()
    src.send_stream_block(voice)
    assert wait_for(lambda: heard_dst, 5) and heard_dst[0] == voice
    assert relay.aes_key is None and voice not in relay_heard
    src.stop_call(); dst.stop_call()
    src.close(); dst.close()


def test_second_call_never_reuses_a_nonce(ids):
    """Every call in a session encrypts with the same AES key, so the UDP packet counter
    (the GCM nonce) must keep counting across calls, control packets included."""
    src, dst = Peer(ids[0], "alice", on_log=lambda s: None), Peer(ids[1], "bob", on_log=lambda s: None)
    port, t, _ = start_dest(dst)
    src.connect("127.0.0.1", port); t.join(5)
    nonces = []
    real = src.channel.cipher.encrypt
    src.channel.cipher.encrypt = lambda data, nonce, aad=b"": (nonces.append(nonce), real(data, nonce, aad))[1]
    for _ in range(2):
        src.start_call(decrypt=False)
        src.send_stream_block(tone(0.03, 440))
        src.set_call_decrypt(True)                      # 3 copies of the switch
        src.send_stream_block(tone(0.03, 440))
        src.stop_call()
    assert len(nonces) == 2 * (1 + 3 + 1)
    assert len(set(nonces)) == len(nonces), "a GCM nonce was reused"
    src.close(); dst.close()

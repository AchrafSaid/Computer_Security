import hashlib
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import audio
from . import protocol as P

DEFAULT_PORT = 12347
CHUNK = 32 * 1024
GCM_TAG = 16          # bytes AES-GCM appends to every packet
CTRL_MAX = 64         # call-control packets are tiny; an audio packet carries ~1 KB of sound
CTRL_DECRYPT = 0x01   # control message: [CTRL_DECRYPT, 1 = decrypt on / 0 = off]

K_BEGIN, K_CHUNK, K_END, K_TEXT, K_STREAM = 0x10, 0x11, 0x12, 0x20, 0x30


@dataclass
class VoiceMessage:
    msg_id: int
    sample_rate: int
    channels: int
    sample_width: int
    pcm: bytes
    sender: str
    received_at: float = field(default_factory=time.time)

    @property
    def duration(self) -> float:
        frame = self.channels * self.sample_width
        return len(self.pcm) / frame / self.sample_rate if frame and self.sample_rate else 0.0


class Peer:
    def __init__(self, passphrase: str, name: str,
                 on_voice: Callable[[VoiceMessage], None] = lambda m: None,
                 on_text: Callable[[str, str], None] = lambda s, t: None,
                 on_log: Callable[[str], None] = print,
                 on_closed: Callable[[Optional[Exception]], None] = lambda e: None,
                 on_stream: Callable[[bytes], None] = lambda b: None,
                 on_decrypt: Callable[[bool], None] = lambda on: None):
        self.passphrase = passphrase
        self.name = name
        self.on_voice, self.on_text, self.on_log, self.on_closed = on_voice, on_text, on_log, on_closed
        self.on_stream = on_stream
        self.on_decrypt = on_decrypt      # the other side switched Decrypt on/off for both of us
        # Call audio is decrypted unless this is False: then every packet is played exactly
        # as it crossed the network, still encrypted - which sounds like noise.
        self.call_decrypt = True
        self._ctrl_seen = -1
        self._udp_lock = threading.Lock()
        self.channel: Optional[P.SecureChannel] = None
        self._listener: Optional[socket.socket] = None
        self._next_msg_id = 1
        self._incoming = {}
        self._reader: Optional[threading.Thread] = None
        self._listen_port: Optional[int] = None
        self._call = False
        self._udp: Optional[socket.socket] = None
        self._udp_target = None
        self._udp_seq = 0
        self._udp_send_dir = P.UDP_DIR_INITIATOR
        self._udp_recv_dir = P.UDP_DIR_RESPONDER

    def listen_and_accept(self, port: int = DEFAULT_PORT, host: str = "0.0.0.0",
                          timeout: Optional[float] = None,
                          ready: Optional[threading.Event] = None) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        srv.settimeout(timeout)
        self._listener = srv
        self._listen_port = srv.getsockname()[1]
        self.on_log(f"Listening on {host}:{srv.getsockname()[1]} ...")
        if ready:
            ready.set()
        try:
            conn, addr = srv.accept()
        finally:
            srv.close()
            self._listener = None
        conn.settimeout(None)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.on_log(f"Connection from {addr[0]}:{addr[1]}")
        self._start(P.handshake_responder(conn, self.passphrase, self.name))

    def connect(self, host: str, port: int = DEFAULT_PORT, timeout: float = 10.0) -> None:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(None)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.on_log(f"Connected to {host}:{port}")
        self._start(P.handshake_initiator(sock, self.passphrase, self.name))

    def _start(self, channel: P.SecureChannel) -> None:
        self.channel = channel
        lk = channel.layer_keys
        key_id = hashlib.sha256(lk.aes).hexdigest()[:8]
        self.on_log(f"Secure session with '{channel.peer_name}' (shared passphrase verified by both sides)")
        self.on_log(f"  Cipher: AES-256-GCM | session key id {key_id}")
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def send_voice(self, pcm: bytes, sample_rate: int, channels: int = 1, sample_width: int = 2) -> int:
        ch = self._require()
        msg_id = self._next_msg_id
        self._next_msg_id += 1
        meta = {"id": msg_id, "rate": sample_rate, "channels": channels, "width": sample_width,
                "size": len(pcm), "sha256": hashlib.sha256(pcm).hexdigest()}
        ch.send(bytes([K_BEGIN]) + json.dumps(meta).encode())
        mid = msg_id.to_bytes(4, "big")
        total = (len(pcm) + CHUNK - 1) // CHUNK
        for n, i in enumerate(range(0, len(pcm), CHUNK), 1):
            ch.send(bytes([K_CHUNK]) + mid + pcm[i:i + CHUNK])
            if n % 20 == 0 and n < total:
                self.on_log(f"  sending… {n}/{total} chunks")
        ch.send(bytes([K_END]) + mid)
        self.on_log(f"Sent voice message #{msg_id}: {len(pcm)} bytes, "
                    f"{(len(pcm) + CHUNK - 1) // CHUNK} encrypted chunks")
        return msg_id

    def send_text(self, text: str) -> None:
        self._require().send(bytes([K_TEXT]) + text.encode())

    def start_call(self, decrypt: bool = True) -> None:
        """Open the live UDP voice path. With decrypt=False you hear only the encrypted
        packets (noise) until set_call_decrypt(True) runs on either side."""
        ch = self._require()
        if self._call:
            return
        # _udp_seq is deliberately NOT reset: every call in a session uses the same AES
        # key, so starting the packet counter at 0 again would repeat GCM nonces.
        self._ctrl_seen = -1
        self.call_decrypt = decrypt
        role = ch.send_dir
        self._udp_send_dir = P.UDP_DIR_INITIATOR if role == P.DIR_INITIATOR else P.UDP_DIR_RESPONDER
        self._udp_recv_dir = P.UDP_DIR_RESPONDER if role == P.DIR_INITIATOR else P.UDP_DIR_INITIATOR
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if role == P.DIR_INITIATOR:
            u.bind(("0.0.0.0", 0))
            self._udp_target = ch.sock.getpeername()
        else:
            u.bind(("0.0.0.0", self._listen_port or 0))
            self._udp_target = None
        self._udp = u
        self._call = True
        threading.Thread(target=self._udp_recv_loop, daemon=True).start()
        self.on_log("Live call started (real-time UDP audio)")
        if not decrypt:
            self.on_log("You hear the call still encrypted (noise) until someone presses Decrypt")

    def _take_udp_seq(self) -> int:
        # Audio (sound-card thread) and control packets (GUI thread) share one counter, and a
        # GCM nonce must never repeat under the same key - so each number is handed out once.
        with self._udp_lock:
            seq = self._udp_seq
            self._udp_seq += 1
        return seq

    def send_stream_block(self, block: bytes) -> None:
        if not self._call or self._udp is None or self._udp_target is None:
            return
        seq = self._take_udp_seq()
        try:
            ct = self.channel.cipher.encrypt(block, P.udp_nonce(self._udp_send_dir, seq),
                                             P.udp_aad(self._udp_send_dir, seq))
            self._udp.sendto(seq.to_bytes(8, "big") + ct, self._udp_target)
        except Exception:
            pass

    def set_call_decrypt(self, on: bool) -> None:
        """Hear the call decrypted (on) or as raw ciphertext, i.e. noise (off) - and switch
        the other side too. The switch travels as a small encrypted control packet on the
        call's own UDP socket, so one press on either laptop switches both."""
        self.call_decrypt = on
        self._send_ctrl(bytes([CTRL_DECRYPT, 1 if on else 0]))
        self.on_log("Decrypt ON - you now hear each other" if on
                    else "Decrypt OFF - both sides hear the encrypted call (noise) again")

    def _send_ctrl(self, msg: bytes, copies: int = 3) -> None:
        u, target = self._udp, self._udp_target
        if not self._call or u is None or target is None:
            return
        for _ in range(copies):          # UDP may drop one; the other side ignores repeats
            seq = self._take_udp_seq()
            try:
                ct = self.channel.cipher.encrypt(msg, P.udp_nonce(self._udp_send_dir, seq),
                                                 P.udp_ctrl_aad(self._udp_send_dir, seq))
                u.sendto(seq.to_bytes(8, "big") + ct, target)
            except Exception:
                pass

    def _on_ctrl(self, seq: int, body: bytes) -> None:
        try:
            msg = self.channel.cipher.decrypt(body, P.udp_nonce(self._udp_recv_dir, seq),
                                              P.udp_ctrl_aad(self._udp_recv_dir, seq))
        except Exception:
            return                       # not sealed with this session's key: ignore it
        if seq <= self._ctrl_seen:
            return                       # a repeat copy, or an older switch that arrived late
        self._ctrl_seen = seq
        if len(msg) == 2 and msg[0] == CTRL_DECRYPT:
            on = bool(msg[1])
            if on != self.call_decrypt:
                self.call_decrypt = on
                who = self.channel.peer_name if self.channel else "the other side"
                self.on_log(f"'{who}' pressed Decrypt - you now hear each other" if on
                            else f"'{who}' stopped decrypting - you hear noise again")
                self.on_decrypt(on)

    def _udp_recv_loop(self) -> None:
        u = self._udp
        while self._call and u is not None:
            try:
                data, addr = u.recvfrom(65536)
            except OSError:
                break
            if self._udp_target is None:
                self._udp_target = addr
            if len(data) < 8:
                continue
            seq, body = int.from_bytes(data[:8], "big"), data[8:]
            if len(body) <= CTRL_MAX:
                self._on_ctrl(seq, body)
                continue
            if not self.call_decrypt:
                # Decrypt is off: play the packet exactly as it crossed the network, still
                # encrypted. The tag is left out so the noise lasts as long as the sound.
                self.on_stream(audio.ciphertext_as_noise(body[:-GCM_TAG]))
                continue
            try:
                pt = self.channel.cipher.decrypt(body, P.udp_nonce(self._udp_recv_dir, seq),
                                                 P.udp_aad(self._udp_recv_dir, seq))
            except Exception:
                continue
            self.on_stream(pt)

    def stop_call(self) -> None:
        if self._call:
            self._call = False
            u, self._udp = self._udp, None
            if u is not None:
                try:
                    u.close()
                except OSError:
                    pass
            self.on_log("Live call ended")

    def _require(self) -> P.SecureChannel:
        if not self.channel:
            raise RuntimeError("not connected")
        return self.channel

    def _read_loop(self) -> None:
        err: Optional[Exception] = None
        try:
            while True:
                pt = self.channel.recv()
                if pt is None:
                    self.on_log("Peer closed the session")
                    break
                self._handle(pt)
        except P.SecurityError as e:
            err = e
            self.on_log(f"SECURITY ALERT: {e} -- session terminated")
        except (ConnectionError, OSError) as e:
            err = e
            self.on_log(f"Connection lost: {e}")
        except Exception as e:
            err = e
            self.on_log(f"Protocol error: {e}")
        finally:
            try:
                self.channel.sock.close()
            except OSError:
                pass
            self.on_closed(err)

    def _handle(self, pt: bytes) -> None:
        kind, body = pt[0], pt[1:]
        if kind == K_BEGIN:
            meta = json.loads(body)
            self._incoming[meta["id"]] = (meta, bytearray())
        elif kind == K_CHUNK:
            mid = int.from_bytes(body[:4], "big")
            self._incoming[mid][1].extend(body[4:])
        elif kind == K_END:
            mid = int.from_bytes(body[:4], "big")
            meta, buf = self._incoming.pop(mid)
            pcm = bytes(buf)
            if len(pcm) != meta["size"] or hashlib.sha256(pcm).hexdigest() != meta["sha256"]:
                raise P.SecurityError(f"voice message #{mid} failed end-to-end hash check")
            msg = VoiceMessage(mid, meta["rate"], meta["channels"], meta["width"], pcm,
                               self.channel.peer_name)
            self.on_log(f"Received voice message #{mid}: {msg.duration:.1f}s, SHA-256 verified")
            self.on_voice(msg)
        elif kind == K_STREAM:
            self.on_stream(body)
        elif kind == K_TEXT:
            self.on_text(self.channel.peer_name, body.decode(errors="replace"))
        else:
            raise P.ProtocolError(f"unknown message kind {kind}")

    def close(self) -> None:
        if self.channel:
            self.channel.close()
        if self._listener:
            try:
                self._listener.close()
            except OSError:
                pass

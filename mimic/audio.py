import threading
import wave
from typing import Callable, Dict, Optional, Tuple

SAMPLE_RATE = 16000
CHANNELS = 1
SAMPLE_WIDTH = 2
# Frames per live-call UDP packet. Kept small so one packet (block*2 bytes of
# PCM + 24 bytes crypto/seq + 28 bytes IP/UDP) stays under Tailscale's 1280-byte
# tunnel MTU: 480 -> ~1012-byte packets, no IP fragmentation. Larger blocks (e.g.
# 800 = 1652 bytes) fragment and lose a whole block if either half drops over the
# internet, which sounds like heavy cutting. 480 frames = 30ms at 16kHz.
STREAM_BLOCK = 480


class Recorder:
    def __init__(self, sample_rate: int = SAMPLE_RATE, channels: int = CHANNELS):
        self.sample_rate, self.channels = sample_rate, channels
        self._chunks = []
        self._stream = None
        self._recording = False
        self._on_block = None
        self._lock = threading.Lock()
        self.level = 0.0

    def _cb(self, indata, frames, t, status):
        block = bytes(indata)
        cb = self._on_block
        with self._lock:
            if self._recording and cb is None:
                self._chunks.append(block)
        try:
            import numpy as np
            x = np.frombuffer(block, dtype=np.int16).astype(np.float32)
            self.level = min(1.0, float(np.sqrt(np.mean(x * x))) / 6000.0) if len(x) else 0.0
        except Exception:
            pass
        if cb is not None and self._recording:
            cb(block)

    def start(self, on_block: Optional[Callable[[bytes], None]] = None,
              device: Optional[int] = None) -> None:
        import sounddevice as sd
        self._on_block = on_block
        with self._lock:
            self._chunks = []
            self._recording = True
        self._stream = sd.RawInputStream(samplerate=self.sample_rate, channels=self.channels,
                                         dtype="int16", blocksize=STREAM_BLOCK if on_block else 0,
                                         device=device, callback=self._cb)
        self._stream.start()

    def stop(self) -> bytes:
        with self._lock:
            self._recording = False
            data = b"".join(self._chunks)
            self._chunks = []
        self._on_block = None
        self.level = 0.0
        stream, self._stream = self._stream, None
        if stream is not None:
            def shutdown():
                try:
                    stream.abort()
                    stream.close()
                except Exception:
                    pass
            threading.Thread(target=shutdown, daemon=True).start()
        return data


def _mix_pcm(chunks: list, need: int) -> bytes:
    if not chunks:
        return b"\x00" * need
    if len(chunks) == 1 and len(chunks[0]) == need:
        return chunks[0]
    try:
        import numpy as np
        acc = np.zeros(need // 2, dtype=np.int32)
        for c in chunks:
            a = np.frombuffer(c, dtype="<i2").astype(np.int32)
            acc[:len(a)] += a
        np.clip(acc, -32768, 32767, out=acc)
        return acc.astype("<i2").tobytes()
    except Exception:
        best = max(chunks, key=len)
        return bytes(best) + b"\x00" * (need - len(best))


class StreamPlayer:
    def __init__(self, sample_rate: int = SAMPLE_RATE, channels: int = CHANNELS,
                 max_delay_ms: int = 2000, target_ms: int = 250, stall_ms: int = 400):
        self.sample_rate, self.channels = sample_rate, channels
        self._tracks: Dict[object, bytearray] = {}
        self._playing: Dict[object, bool] = {}
        self._dry: Dict[object, int] = {}
        self._lock = threading.Lock()
        bytes_per_ms = sample_rate * channels * SAMPLE_WIDTH / 1000
        self._max_buf = int(bytes_per_ms * max_delay_ms)
        self._target = int(bytes_per_ms * target_ms)
        self._stall = int(bytes_per_ms * stall_ms)
        self._stream = None

    def _cb(self, outdata, frames, t, status):
        need = len(outdata)
        chunks = []
        with self._lock:
            for track, buf in self._tracks.items():
                if len(buf) > self._max_buf:
                    del buf[:len(buf) - self._max_buf]
                # Jitter buffer: hold back until `target` is buffered, then play.
                # The voice changer and the network deliver audio in small bursts,
                # so without a cushion the buffer empties between bursts and the
                # voice stutters.
                if not self._playing.get(track, False):
                    if len(buf) >= self._target:
                        self._playing[track] = True
                        self._dry[track] = 0
                    else:
                        continue
                take = min(need, len(buf))
                if take:
                    chunks.append(bytes(buf[:take]))
                    del buf[:take]
                # Soft underrun: when a burst is late the buffer runs dry. We do
                # NOT force a full re-buffer here - doing that silenced the voice
                # for a whole cushion (~target_ms) every time a packet slipped,
                # which is the audible "cutting" when a call is live. Instead we
                # keep playing and let _mix_pcm pad the shortfall with silence, so
                # a late packet costs only the few ms that were actually missing.
                # Only when a track stays dry for `stall_ms` on end (the talker
                # really stopped) do we re-arm the cushion, so the next utterance
                # starts cleanly instead of mid-burst.
                shortfall = need - take
                if shortfall > 0:
                    self._dry[track] = self._dry.get(track, 0) + shortfall
                    if self._dry[track] >= self._stall:
                        self._playing[track] = False
                        self._dry[track] = 0
                else:
                    self._dry[track] = 0
        outdata[:] = _mix_pcm(chunks, need)

    def start(self) -> None:
        import sounddevice as sd
        self._stream = sd.RawOutputStream(samplerate=self.sample_rate, channels=self.channels,
                                          dtype="int16", blocksize=STREAM_BLOCK, callback=self._cb)
        self._stream.start()

    def feed(self, block: bytes, track: object = 0) -> None:
        with self._lock:
            buf = self._tracks.get(track)
            if buf is None:
                buf = self._tracks[track] = bytearray()
            buf += block
            if len(buf) > self._max_buf:
                del buf[:len(buf) - self._max_buf]

    def stop(self) -> None:
        stream, self._stream = self._stream, None
        with self._lock:
            self._tracks.clear()
            self._playing.clear()
            self._dry.clear()
        if stream is not None:
            def shutdown():
                try:
                    stream.abort()
                    stream.close()
                except Exception:
                    pass
            threading.Thread(target=shutdown, daemon=True).start()


def ciphertext_as_noise(ct: bytes) -> bytes:
    """Play encrypted bytes as if they were 16-bit audio. AES-GCM output is
    indistinguishable from random, so this is white noise: what the call sounds like
    without the key. Scaled down 4x (-12 dB) so it is not painfully loud. The man in the
    middle hears exactly this, and so do the peers until someone presses Decrypt."""
    import numpy as np
    raw = bytes(ct[: len(ct) // 2 * 2])
    if not raw:
        return b""
    return (np.frombuffer(raw, dtype="<i2") // 4).astype("<i2").tobytes()


def list_input_devices() -> list:
    """Return [(index, name), …] for every input-capable device, default first.
    Used to pick a virtual cable (e.g. BlackHole) that carries seed-VC's cloned
    voice, so the man in the middle can inject it as the sender during a takeover."""
    import sounddevice as sd
    try:
        devices = sd.query_devices()
    except Exception:
        return [(None, "System default")]
    try:
        default_in = sd.default.device[0]
    except Exception:
        default_in = None
    out = [(None, "System default")]
    for i, d in enumerate(devices):
        if d.get("max_input_channels", 0) > 0:
            tag = "  (default)" if i == default_in else ""
            out.append((i, f"{d['name']}{tag}"))
    return out


def play(pcm: bytes, sample_rate: int = SAMPLE_RATE, channels: int = CHANNELS) -> None:
    import numpy as np
    import sounddevice as sd
    arr = np.frombuffer(pcm, dtype=np.int16)
    if channels > 1:
        arr = arr.reshape(-1, channels)
    sd.play(arr, samplerate=sample_rate)


def stop_playback() -> None:
    import sounddevice as sd
    sd.stop()


def save_wav(path: str, pcm: bytes, sample_rate: int = SAMPLE_RATE,
             channels: int = CHANNELS, sample_width: int = SAMPLE_WIDTH) -> None:
    with wave.open(path, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(sample_width)
        w.setframerate(sample_rate)
        w.writeframes(pcm)


def load_wav(path: str) -> Tuple[bytes, int, int, int]:
    with wave.open(path, "rb") as w:
        return w.readframes(w.getnframes()), w.getframerate(), w.getnchannels(), w.getsampwidth()

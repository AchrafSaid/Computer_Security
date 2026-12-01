import queue
import threading
import wave
from typing import Callable, Optional, Tuple

SAMPLE_RATE = 16000
CHANNELS = 1
SAMPLE_WIDTH = 2
STREAM_BLOCK = 800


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

    def start(self, on_block: Optional[Callable[[bytes], None]] = None) -> None:
        import sounddevice as sd
        self._on_block = on_block
        with self._lock:
            self._chunks = []
            self._recording = True
        self._stream = sd.RawInputStream(samplerate=self.sample_rate, channels=self.channels,
                                         dtype="int16", blocksize=STREAM_BLOCK if on_block else 0,
                                         callback=self._cb)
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


class StreamPlayer:
    def __init__(self, sample_rate: int = SAMPLE_RATE, channels: int = CHANNELS,
                 max_delay_ms: int = 250):
        self.sample_rate, self.channels = sample_rate, channels
        self._q: "queue.Queue[bytes]" = queue.Queue()
        self._buf = bytearray()
        self._max_buf = int(sample_rate * channels * SAMPLE_WIDTH * max_delay_ms / 1000)
        self._stream = None

    def _cb(self, outdata, frames, t, status):
        need = len(outdata)
        while True:
            try:
                self._buf += self._q.get_nowait()
            except queue.Empty:
                break
        if len(self._buf) > self._max_buf:
            del self._buf[:len(self._buf) - self._max_buf]
        if len(self._buf) >= need:
            outdata[:] = self._buf[:need]
            del self._buf[:need]
        else:
            n = len(self._buf)
            outdata[:n] = self._buf
            outdata[n:] = b"\x00" * (need - n)
            self._buf.clear()

    def start(self) -> None:
        import sounddevice as sd
        self._stream = sd.RawOutputStream(samplerate=self.sample_rate, channels=self.channels,
                                          dtype="int16", blocksize=STREAM_BLOCK, callback=self._cb)
        self._stream.start()

    def feed(self, block: bytes) -> None:
        self._q.put(block)

    def stop(self) -> None:
        stream, self._stream = self._stream, None
        self._buf = bytearray()
        try:
            while True:
                self._q.get_nowait()
        except queue.Empty:
            pass
        if stream is not None:
            def shutdown():
                try:
                    stream.abort()
                    stream.close()
                except Exception:
                    pass
            threading.Thread(target=shutdown, daemon=True).start()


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

import hmac
import time
from typing import Callable, Iterable, List, Optional


def splice_voice(pcm: bytes, rate: int, order: Optional[List[int]] = None,
                 win_ms: int = 20, thresh_ratio: float = 0.08, min_gap_ms: int = 120,
                 gap_ms: int = 80) -> bytes:
    import numpy as np
    x = np.frombuffer(pcm[: len(pcm) // 2 * 2], dtype="<i2")
    if len(x) == 0:
        return pcm
    win = max(1, rate * win_ms // 1000)
    nwin = len(x) // win
    if nwin < 2:
        return pcm
    xf = x.astype(np.float32)
    energy = np.sqrt(np.array([np.mean(xf[i * win:(i + 1) * win] ** 2) for i in range(nwin)]) + 1e-9)
    thr = energy.max() * thresh_ratio
    voiced = energy > thr
    gap = max(1, min_gap_ms // win_ms)
    segs, i = [], 0
    while i < nwin:
        if voiced[i]:
            j, silence = i, 0
            while j < nwin and (voiced[j] or silence < gap):
                silence = 0 if voiced[j] else silence + 1
                j += 1
            segs.append((i * win, min(j * win, len(x))))
            i = j
        else:
            i += 1
    if len(segs) < 2:
        k = 6
        step = max(1, len(x) // k)
        segs = [(p, min(p + step, len(x))) for p in range(0, step * k, step)]
    if order is None:
        order = list(reversed(range(len(segs))))
    silence_gap = np.zeros(int(rate * gap_ms / 1000), dtype="<i2")
    out = []
    for idx in order:
        if 0 <= idx < len(segs):
            a, b = segs[idx]
            out.append(x[a:b])
            out.append(silence_gap)
    spliced = np.concatenate(out) if out else x
    return spliced.astype("<i2").tobytes()


def pin_candidates(digits: int = 4) -> Iterable[str]:
    fmt = "%0" + str(digits) + "d"
    for i in range(10 ** digits):
        yield fmt % i


def brute_force_passphrase(name_i: str, name_r: str, nonce_i: bytes, nonce_r: bytes,
                           received_proof: bytes, role: bytes = b"R",
                           iterations: Optional[int] = None,
                           candidates: Optional[Iterable[str]] = None,
                           on_progress: Optional[Callable[[int], None]] = None,
                           progress_every: int = 1000) -> dict:
    from . import protocol as P
    from .keys import PBKDF2_ITERATIONS, proof as make_proof
    iters = PBKDF2_ITERATIONS if iterations is None else iterations
    cands = pin_candidates() if candidates is None else candidates
    t = time.time()
    tries = 0
    for cand in cands:
        tries += 1
        akey, transcript, lk = P.recompute_session(cand, name_i, name_r, nonce_i, nonce_r, iters)
        if hmac.compare_digest(make_proof(akey, role, transcript), received_proof):
            return {"success": True, "passphrase": cand, "aes_key": lk.aes,
                    "tries": tries, "secs": time.time() - t}
        if on_progress and tries % progress_every == 0:
            on_progress(tries)
    return {"success": False, "passphrase": None, "aes_key": None,
            "tries": tries, "secs": time.time() - t}

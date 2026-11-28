import hmac
import time
from typing import Callable, Iterable, Optional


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

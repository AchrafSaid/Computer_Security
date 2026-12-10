# Voice changer (seed-vc)

mimic's live voice changer is [seed-vc](https://github.com/Plachtaa/seed-vc) at upstream commit
`51383efd921027683c89e5348211d93ff12ac2a8`, plus the local changes kept in this folder. seed-vc is
GPL-3.0, and so is `real-time-gui.patch`, which modifies one of its files.

| File | What it is |
|---|---|
| `real-time-gui.patch` | Live-use fixes to `real-time-gui.py`: inference runs on a worker thread that feeds an output ring buffer (no gap after every block), the output stream gets a bigger buffer (`latency=(0.1, 0.4)`), and `SEEDVC_NO_VAD=1` swaps the slow VAD model for an energy gate (threshold `SEEDVC_GATE_DB`, default -40 dBFS). |
| `run_rtgui.py` | Launcher that maps Tk's old `trace` API onto Tk 9 (Homebrew Python 3.12), then runs `real-time-gui.py`. |
| `make_dataset.sh` | Splits one long recording of the target voice into 10 s clips in `~/seed-vc/data/sender/`. |
| `config.json` | Saved GUI settings (`configs/inuse/config.json`): MacBook mic in, BlackHole 2ch out, 3 diffusion steps, 0.5 s blocks, reference clip `data/sender/clip_005.wav`. |
| `requirements-freeze.txt` | Exact package versions of the working `.venv` (Python 3.12, Apple Silicon). |

**Not in git:** the voice recordings (`sender_5min.wav`, `data/sender/`) and the fine-tuned model
`runs/sender_ft/ft_model.pth` (108 MB: over GitHub's file limit, and a clone of a real voice).
Keep a private backup of both.

## Restore (Apple Silicon Mac)

Needs Homebrew Python 3.12 and `brew install ffmpeg blackhole-2ch`.

```bash
git clone https://github.com/Plachtaa/seed-vc.git ~/seed-vc
cd ~/seed-vc && git checkout 51383efd921027683c89e5348211d93ff12ac2a8
V="/path/to/Computer_Security/voice-changer"    # this folder
git apply "$V/real-time-gui.patch"
cp "$V/run_rtgui.py" "$V/make_dataset.sh" .
mkdir -p configs/inuse && cp "$V/config.json" configs/inuse/
python3.12 -m venv .venv && .venv/bin/pip install -r "$V/requirements-freeze.txt"
```

If the pinned install fails, install upstream's `requirements-mac.txt` instead.

Rebuild the voice model from the recording (this also recreates the reference clip the config uses):

```bash
bash make_dataset.sh /path/to/sender_5min.wav
PYTORCH_ENABLE_MPS_FALLBACK=1 .venv/bin/python train.py \
  --config ./configs/presets/config_dit_mel_seed_uvit_xlsr_tiny.yml \
  --dataset-dir ./data/sender --run-name sender_ft \
  --batch-size 2 --max-steps 300 --save-every 100
```

## Run

```bash
cd ~/seed-vc
SEEDVC_NO_VAD=1 PYTORCH_ENABLE_MPS_FALLBACK=1 .venv/bin/python run_rtgui.py --fp16 True \
  --checkpoint-path ./runs/sender_ft/ft_model.pth \
  --config-path ./configs/presets/config_dit_mel_seed_uvit_xlsr_tiny.yml
```

Press **Start Voice Conversion**, then in mimic pick **BlackHole 2ch** under *Voice input*:

    mic -> seed-vc -> BlackHole 2ch -> mimic relay

If the gate cuts off quiet speech, lower it (`SEEDVC_GATE_DB=-45`). If room noise leaks through
during pauses, raise it (`SEEDVC_GATE_DB=-35`).

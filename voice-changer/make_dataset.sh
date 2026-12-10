#!/bin/bash
# Split one long recording of the sender into 10s clips for seed-VC fine-tuning.
# Usage:  bash make_dataset.sh /path/to/sender_5min.wav
set -e
SRC="$1"
OUT="$HOME/seed-vc/data/sender"
if [ -z "$SRC" ] || [ ! -f "$SRC" ]; then echo "give a path to an existing audio file"; exit 1; fi
rm -rf "$OUT"; mkdir -p "$OUT"
ffmpeg -y -i "$SRC" -ar 22050 -ac 1 -f segment -segment_time 10 "$OUT/clip_%03d.wav" 2>/dev/null
# drop any final clip shorter than 1s (trainer skips <1s, but keep it tidy)
echo "made $(ls "$OUT"/*.wav | wc -l | tr -d ' ') clips in $OUT"

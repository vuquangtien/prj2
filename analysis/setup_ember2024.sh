#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VENV="$ROOT/.venv-ember2024"
MODEL_DIR="$ROOT/data/models"
MODEL="$MODEL_DIR/EMBER2024_PE.model"
MODEL_URL="https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/main/EMBER2024_PE.model"
MODEL_SHA256="4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"
THREMBER_COMMIT="0ef753e81d98bf209f71b03cd331dfc190b5b54d"

python -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install \
  "git+https://github.com/FutureComputing4AI/EMBER2024.git@$THREMBER_COMMIT"
# thrember commit above imports SignedPEFile from the pre-0.9 Signify API;
# upstream currently lacks an upper bound, so pin the compatible release.
"$VENV/bin/python" -m pip install "signify==0.7.1"

mkdir -p "$MODEL_DIR"
tmp=$(mktemp "$MODEL_DIR/.EMBER2024_PE.model.XXXXXX")
cleanup() { rm -f "$tmp"; }
trap cleanup EXIT
curl --fail --location --silent --show-error "$MODEL_URL" --output "$tmp"
printf '%s  %s\n' "$MODEL_SHA256" "$tmp" | sha256sum --check --status
mv "$tmp" "$MODEL"
chmod 0644 "$MODEL"
trap - EXIT

"$VENV/bin/python" -c 'import lightgbm, thrember; print("EMBER2024 runtime ready")'
sha256sum "$MODEL"

#!/usr/bin/env bash
# Regenerates docs/assets/demo.svg from the synthetic corpus.
# Needs asciinema 2.x (uv tool install asciinema) and npx (svg-term-cli runs through it).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

make -C "$root" corpus >/dev/null
cp "$root/tmp-samples/corpus/pdf-hidden-white-prompt-invoice.pdf" "$work/invoice.pdf"

mkdir -p "$root/docs/assets"
(
    cd "$work"
    COLUMNS=120 asciinema rec --quiet --overwrite --cols 120 --rows 22 \
        -c "uv run -q --project $root --no-sync bash $root/scripts/demo.sh" demo.cast
    npx --yes svg-term-cli@2.1.1 --in demo.cast --out "$root/docs/assets/demo.svg" \
        --window --no-cursor --width 120 --height 22
)

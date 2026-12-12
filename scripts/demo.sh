#!/usr/bin/env bash
set -eu

type_and_run() {
    printf '\033[1;32m$\033[0m '
    for ((i = 0; i < ${#1}; i++)); do
        printf '%s' "${1:i:1}"
        sleep 0.03
    done
    sleep 0.5
    printf '\n'
    bash -c "$1" || true
    sleep "${2:-2.5}"
}

type_and_run 'filevet scan --policy ai-ingestion --format table invoice.pdf | head -n 12' 4
type_and_run 'filevet extract --visible-only invoice.pdf'

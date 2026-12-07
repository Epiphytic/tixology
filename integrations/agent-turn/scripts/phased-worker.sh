#!/bin/sh
# Provision from the operator's configured project. Keep retry and signer identity stable.
set -eu
if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
    echo 'Usage: phased-worker.sh OPERATION IDENTITY_FILE' >&2
    exit 2
fi
case "$2" in
    /*) ;;
    *) echo 'Use an absolute path for the signer pointer.' >&2; exit 2 ;;
esac
if [ -n "${TIXOLOGY_PROFILE:-}" ] || [ -n "${TIXOLOGY_IDENTITY_FILE:-}" ]; then
    echo 'Run from the configured operator checkout without an explicit worker identity.' >&2
    exit 2
fi
case "${TIXOLOGY_TURN_BINARY:-}" in
    "") binary=tix ;;
    /*) binary=$TIXOLOGY_TURN_BINARY ;;
    *) echo 'Use an absolute TIXOLOGY_TURN_BINARY path.' >&2; exit 2 ;;
esac
exec "$binary" subagent new --operation "$1" --identity-out "$2" --nogrants \
    --grant read:/task/ --grant claim:/task/ --grant suggest:/task/ \
    --grant read:/spec/ --grant suggest:/spec/

#!/bin/sh
# Provision from the operator's configured project. Keep retry and signer identity stable.
set -eu
if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
    echo 'Usage: phased-worker.sh OPERATION IDENTITY_FILE' >&2
    exit 2
fi
exec tix subagent new --operation "$1" --identity-out "$2" --nogrants \
    --grant read:/task/ --grant claim:/task/ --grant suggest:/task/ \
    --grant read:/spec/ --grant suggest:/spec/

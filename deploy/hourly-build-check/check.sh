#!/bin/bash
set -eu
umask 077
here="$(cd "$(dirname "$0")" && pwd -P)"
exec /usr/bin/python3 -B "$here/observe.py" --check

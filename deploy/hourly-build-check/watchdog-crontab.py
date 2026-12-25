"""Prepare a crontab for the existing hourly verifier watchdog."""

import argparse
import os
from pathlib import Path
import re
import sys

LEGACY = b"12"
CADENCE = b"2-59/5"
ROW = re.compile(rb"^[ \t]*(?P<minute>[^ \t]+)(?:[ \t]+\*){4}[ \t]+(?P<command>.+)\n$")
SCRIPT = re.compile(rb'''/cron-check\.py(?=[ \t'";&|<>%\n]|$)''')
VARIABLE = re.compile(rb"^[A-Za-z_][A-Za-z_0-9]*[ \t]*=")


def watchdog(data, command):
    if data and not data.endswith(b"\n"):
        raise ValueError("crontab must end with a newline")
    lines = data.splitlines(keepends=True)
    found = None
    for index, line in enumerate(lines):
        active = line.lstrip()
        if active.startswith(b"#") or VARIABLE.match(active) or not SCRIPT.search(active):
            continue
        row = ROW.fullmatch(line)
        if not row or row["command"] != command or row["minute"] not in (LEGACY, CADENCE):
            raise ValueError("unexpected watchdog entry")
        if found is not None:
            raise ValueError("multiple watchdog entries")
        found = (index, row)
    return lines, found


def prepare(action, data, command, previous):
    lines, found = watchdog(data, command)
    if action == "provision":
        if found is None:
            lines.append(CADENCE + b" * * * * " + command + b"\n")
        elif found[1]["minute"] != CADENCE:
            raise ValueError("legacy watchdog entry exists; use upgrade")
    elif action == "upgrade":
        if found is None:
            raise ValueError("watchdog entry is missing")
        index, row = found
        start, end = row.span("minute")
        lines[index] = lines[index][:start] + CADENCE + lines[index][end:]
    else:
        old_lines, old = watchdog(previous, command)
        old_line = old_lines[old[0]] if old else None
        if found is None:
            if old is not None:
                raise ValueError("watchdog entry is missing")
        else:
            index, row = found
            if lines[index] == old_line:
                return data
            if row["minute"] != CADENCE:
                raise ValueError("watchdog entry differs from installed cadence")
            if old_line is None:
                del lines[index]
            else:
                lines[index] = old_line
    return b"".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("provision", "upgrade", "restore"))
    parser.add_argument("command", help="exact cron command after the five schedule fields")
    parser.add_argument("--previous", type=Path, help="crontab snapshot from before the change")
    args = parser.parse_args()
    if (args.action == "restore") != (args.previous is not None):
        parser.error("use --previous only for restore")
    command = os.fsencode(args.command)
    if not SCRIPT.search(command) or command != command.lstrip() or any(
        char in command for char in (b"\n", b"\r", b"\x00")
    ):
        parser.error("supply the exact cron-check.py command")
    try:
        previous = args.previous.read_bytes() if args.previous is not None else None
        output = prepare(args.action, sys.stdin.buffer.read(), command, previous)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()

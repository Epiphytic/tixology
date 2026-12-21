#!/usr/local/bin/python3 -I
"""Reap exited children in the disposable test image. Leave live children visible."""
import os
import signal


def main():
    signals = {signal.SIGCHLD, signal.SIGTERM, signal.SIGINT}
    signal.pthread_sigmask(signal.SIG_BLOCK, signals)
    while True:
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        if signal.sigwait(signals) != signal.SIGCHLD:
            return


if __name__ == "__main__":
    main()

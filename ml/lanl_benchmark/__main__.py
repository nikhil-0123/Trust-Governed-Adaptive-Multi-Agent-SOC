"""Module entrypoint allowing `python -m ml.lanl_benchmark <command>`."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

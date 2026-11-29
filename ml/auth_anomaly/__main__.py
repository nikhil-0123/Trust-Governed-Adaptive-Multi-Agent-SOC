"""Module execution entrypoint for `python -m ml.auth_anomaly`."""

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())

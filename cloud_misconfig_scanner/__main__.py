"""Enable `python -m cloud_misconfig_scanner` execution."""

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())

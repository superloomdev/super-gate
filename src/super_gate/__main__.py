"""Starts the command line, as ``super-gate`` or as ``python -m super_gate``."""

import sys

from super_gate.main import main


def run() -> None:
    """Hands the arguments over and ends with the exit code."""

    # The installed command calls this function
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    run()

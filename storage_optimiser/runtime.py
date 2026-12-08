import sys

from .paths import FROZEN


def cli_command(*arguments: str) -> list[str]:
    if FROZEN:
        return [sys.executable, "--cli", *arguments]
    return [sys.executable, "-m", "storage_optimiser.cli", *arguments]

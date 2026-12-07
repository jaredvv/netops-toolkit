"""Offline audits for network device configurations."""

__version__ = "0.1.0"

USAGE_EXIT = 2  # same code argparse uses for bad arguments


class UsageError(SystemExit):
    """Bad input (arguments, rules/policy files, inventory): exit 2 with a one-line message."""

    def __init__(self, message: str) -> None:
        super().__init__(USAGE_EXIT)
        self.message = message

    def __str__(self) -> str:
        return self.message

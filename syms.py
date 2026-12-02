import shlex
from typing import TYPE_CHECKING, override

if TYPE_CHECKING:
    from shared import *


class Symbols(gdb.Command):
    """Load symbols from all files, for platforms without working `share`."""

    def __init__(self) -> None:
        super().__init__("symbols", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)
        # https://stackoverflow.com/questions/74952006/setting-command-alias-through-python-api-in-gdb

    @override
    def invoke(self, argument: str, from_tty: bool):
        mappings = get_mappings(from_tty)

        # Drop mappings.
        gdb.execute("symbol-file")

        # Reload mappings.
        for mapping in mappings:
            try:
                # We may need to use add-symbol-file because symbol-file drops all but the last file?
                # https://sourceware.org/gdb/current/onlinedocs/gdb.html/Files.html
                gdb.execute(
                    f"add-symbol-file -o {mapping.start} {shlex.quote(mapping.filename)}"
                )
            except gdb.error as e:
                print(e)
            else:
                print(f"Reading symbols from {mapping.filename}...")


Symbols()

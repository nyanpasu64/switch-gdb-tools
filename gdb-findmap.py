import shlex
import time
from typing import TYPE_CHECKING, override

if TYPE_CHECKING:
    from shared import *

    def import_shared(s: str) -> None: ...


gdb.execute("set python print-stack full")

import_shared("shared")
import_shared("bts")


class PrintAddr(gdb.Command):
    """paddr 0xDEADBEEF [0x100000]
    Prints the value of an address, relative to .text.
    Adds the default homebrew base address of 0x100000 for Ghidra compatibility.
    You can pass in a different base address including 0.
    """

    def __init__(self):
        super().__init__("paddr", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)
        gdb.execute("alias pptr = paddr")

    @override
    def invoke(self, arg: str, from_tty: bool, /):
        args = [""] + shlex.split(arg)

        addr = int(args[1], 0)
        map_offset = get(args, 2, default=ELF_DEFAULT_BASE)
        if not isinstance(map_offset, int):
            map_offset = int(map_offset, 0)

        # Get addresses.
        mappings = get_mappings(from_tty)
        print_addr("", "", addr, mappings, map_offset)


PrintAddr()


import_shared("syms")
gdb.execute("alias syms = symbols")


class AttachToName(gdb.Command):
    """Search for the most recent process name containing a given substring, and attach to it.
    Also checks for a matching PID."""

    def __init__(self):
        super().__init__("name", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)
        gdb.execute("alias pgrep = name")
        gdb.execute("alias proc = name")

    @override
    def invoke(self, argument: str, from_tty: bool) -> None:
        name = argument.strip()

        lines: list[str] = gdb.execute("info os processes", from_tty, True).split("\n")
        for line in reversed(lines):  # test most recent first
            words = [word.strip() for word in line.split(maxsplit=1)]
            # Check for PID or name match.
            if name == get(words, 0, None) or (len(words) > 1 and name in words[1]):
                try:
                    gdb.execute(f"detach", from_tty)
                except gdb.error:
                    pass

                # Needed to prevent `gdb.error: Attaching to process N failed: 01`
                time.sleep(0.1)

                gdb.execute(f"attach {words[0]}", from_tty)
                gdb.execute("syms", from_tty)
                break

        else:
            print(f"cannot attach to {name} (not found)")


AttachToName()


import_shared("unwind")

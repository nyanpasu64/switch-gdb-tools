import shlex
from typing import TYPE_CHECKING, override

if TYPE_CHECKING:
    from shared import *


class BacktraceSwitch(gdb.Command):
    """bts [0x100000]
    Prints a backtrace of the current thread, relative to .text.
    Adds the default homebrew base address of 0x100000 for Ghidra compatibility.
    You can pass in a different base address including 0.
    Values below 0 output absolute addresses.

    https://github.com/NationalSecurityAgency/ghidra/issues/6248 alternatively create label .text at .text
    and enter `.text+(offset)`.
    """

    def __init__(self):
        super(BacktraceSwitch, self).__init__(
            "bts", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION
        )

    @override
    # @print_exc
    def invoke(self, arg: str, from_tty: bool, /):
        args = [""] + shlex.split(arg)

        map_offset = int(get(args, 1, default=ELF_DEFAULT_BASE))

        # Get addresses.
        proc = gdb.selected_inferior()
        if map_offset < 0:
            map_offset = 0
            mappings = []
        else:
            mappings = get_mappings(from_tty)

        # Print active function.
        sp = read_register("sp")  # x31: *data
        pc = read_register("pc")  # x__: *code
        print_addr(0, sp, pc, mappings, map_offset)

        # Print return address of svcWaitSynchronization().
        lr = read_register("lr")  # x30: *code
        pc = max(lr - SUBTRACT, 0)  # preserve nullptr
        print_addr("0.1", "(last LR)", pc, mappings, map_offset)

        # Unwind the frame pointers.
        fp = read_register("fp")  # x29: *data
        depth = 1
        prev_fp = 0
        while fp != 0 and prev_fp != fp:
            prev_fp = fp
            try:
                saved_pc = read_word(proc, fp + 8)
            except Exception as e:
                print("Error reading saved PC:", e)
                break
            pc = max(saved_pc - SUBTRACT, 0)  # preserve nullptr
            print_addr(depth, fp, pc, mappings, map_offset)

            try:
                fp = read_word(proc, fp)
            except Exception as e:
                print("Error reading parent frame:", e)
                break
            depth += 1


# register class instance
BacktraceSwitch()

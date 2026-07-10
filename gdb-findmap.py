from dataclasses import dataclass
import pprint
import shlex
from typing import TYPE_CHECKING, override

if TYPE_CHECKING:
    import gdb


@dataclass
class Mapping:
    filename: str
    start: int
    end: int


def read_register(register: str | gdb.RegisterDescriptor | int) -> int:
    return int(gdb.newest_frame().read_register(register))


class BacktraceSwitch(gdb.Command):
    """bts [0x100000]
    Prints a backtrace of the current thread, relative to .text.
    Adds the default homebrew base address of 0x100000 for Ghidra compatibility.
    You can pass in a different base address including 0.

    https://github.com/NationalSecurityAgency/ghidra/issues/6248 alternatively create label .text at .text
    and enter `.text+(offset)`.
    """

    from_tty: bool

    """Find memory mapping, source file and offset corresponding to address"""

    def __init__(self):
        super(BacktraceSwitch, self).__init__(
            "bts", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION
        )
        self.from_tty = False  # tmp

    def __get_mappings(self) -> list[Mapping]:
        lines: list[str] = gdb.execute("monitor get info", self.from_tty, True).split(
            "\n"
        )
        # print(lines)
        foundStart = False

        mappings: list[Mapping] = []

        for line in lines:
            if foundStart and "0x" in line:
                print(line)
                fields = line.split()
                start = int(fields[0], 0)
                end = int(fields[2], 0)
                file = fields[3] if 3 < len(fields) else "<anonymous>"
                mappings.append(Mapping(filename=file, start=start, end=end))
            elif line.startswith("Modules:"):
                print(line)
                foundStart = True

        print()
        return mappings

    @override
    def invoke(self, arg: str, from_tty: bool, /):
        args = [""] + shlex.split(arg)
        self.from_tty = from_tty

        map_offset = 0x100000
        if 1 < len(args):
            map_offset = int(args[1], 0)

        # Get addresses.
        proc = gdb.selected_inferior()
        mappings = self.__get_mappings()

        # Print active function.
        sp = read_register("sp")  # x31: *data
        pc = read_register("pc")  # x__: *code
        self.__print_addr(0, sp, pc, mappings, map_offset)

        # Print return address of svcWaitSynchronization().
        lr = read_register("lr")  # x30: *code
        pc = max(lr - 4, 0)  # preserve nullptr
        self.__print_addr("0.1", "(call site)", pc, mappings, map_offset)

        # Unwind the frame pointers.
        fp = read_register("fp")  # x29: *data
        depth = 1
        prev_fp = 0
        while fp != 0 and prev_fp != fp:
            prev_fp = fp
            try:
                ret = int.from_bytes(proc.read_memory(fp + 8, 8), "little")
            except gdb.MemoryError as e:
                print("Error reading saved PC:", e)
                break
            pc = max(ret - 4, 0)  # preserve nullptr
            self.__print_addr(depth, fp, pc, mappings, map_offset)

            try:
                fp = int.from_bytes(proc.read_memory(fp, 8), "little")
            except gdb.MemoryError as e:
                print("Error reading parent frame:", e)
                break
            depth += 1

    def __print_addr(
        self,
        depth: object,
        frame: int | str | None,
        pc: int,
        mappings: list[Mapping],
        map_offset: int,
    ):
        """the user must pass in the right map offset for the file.
        if it's the wrong file it's your responsibility to catch."""

        frame_str = ""
        if isinstance(frame, int):
            frame_str = f"(0x{frame:x}) "
        elif isinstance(frame, str):
            frame_str = frame + " "

        at = "+"
        if map_offset != 0:
            at = "@"

        for mapping in mappings:
            if mapping.start <= pc and pc < mapping.end:
                pc_relative = pc - mapping.start
                print(
                    f"#{depth} {frame_str}{mapping.filename} {at} 0x{pc_relative+map_offset:x}"
                )
                break
        else:
            print(f"#{depth} {frame_str}0x{pc:x}")


# register class instance
BacktraceSwitch()  # pyright: ignore[reportUnusedCallResult]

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


class BacktraceSwitch(gdb.Command):
    """bts [0x100000]
    Prints a backtrace of the current thread, relative to .text.
    If you pass in the address of .text in a decompiler, adds it to output absolute addresses.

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

        return mappings

    @override
    def invoke(self, arg: str, from_tty: bool, /):
        args = [""] + shlex.split(arg)
        self.from_tty = from_tty

        map_offset = 0
        if 1 < len(args):
            map_offset = int(args[1], 0)

        # Get addresses.
        proc = gdb.selected_inferior()
        mappings = self.__get_mappings()

        # Print active function.
        sp = int(gdb.newest_frame().read_register("sp"))
        ip = int(gdb.newest_frame().read_register("pc"))
        self.__print_addr(0, ip, mappings, map_offset, sp)

        # Unwind the frame pointers.
        fp = int(gdb.newest_frame().read_register("fp"))
        depth = 1
        prev_fp = 0
        while fp != 0 and prev_fp != fp:
            prev_fp = fp
            ret = int.from_bytes(proc.read_memory(fp + 8, 8), "little")
            ip = max(ret - 4, 0)  # preserve nullptr
            self.__print_addr(depth, ip, mappings, map_offset, fp)

            fp = int.from_bytes(proc.read_memory(fp, 8), "little")
            depth += 1
            # except MemoryError, print a nice little error code?
            # (read_memory(): memoryview).tobytes()?

    def __print_addr(
        self,
        depth: int,
        ip: int,
        mappings: list[Mapping],
        map_offset: int,
        frame: int | None,
    ):
        """the user must pass in the right map offset for the file.
        if it's the wrong file it's your responsibility to catch."""

        frame_str = ""
        if frame is not None:
            frame_str = f"(0x{frame:x}) "

        for mapping in mappings:
            if mapping.start <= ip and ip < mapping.end:
                ip_relative = ip - mapping.start
                print(
                    f"#{depth} {frame_str}{mapping.filename} + 0x{ip_relative+map_offset:x}"
                )
                break
        else:
            print(f"#{depth} {frame_str}0x{ip:x}")


# register class instance
BacktraceSwitch()  # pyright: ignore[reportUnusedCallResult]

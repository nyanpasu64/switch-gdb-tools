from dataclasses import dataclass
import pprint
import shlex
from typing import TYPE_CHECKING, override


if TYPE_CHECKING:
    import gdb

# https://github.com/Tencent/flare/blob/81386ff6329335ca03e2c68ba938f732e548d822/flare/tools/gdb-plugin.py
# def _cast_to_int(value: gdb.Value):
#     """Cast `gdb.Value` to `int`."""
#     # GDB 7.2 cannot cast `gdb.Value` to `int` directly.
#     try:
#         return int(value.cast(gdb.lookup_type('long')))
#     except gdb.error:
#         return int(value.cast(gdb.lookup_type('int')))


@dataclass
class Mapping:
    filename: str
    start: int
    end: int


class BacktraceSwitch(gdb.Command):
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
        """bts [0x100000]
        Returns addresses relative to .text.
        If you pass the Ghidra base address of .text, outputs absolute addresses in the
        Ghidra pre-relocation memory map.

        https://github.com/NationalSecurityAgency/ghidra/issues/6248 alternatively create label .text at .text
        and enter `.text+(offset)`.
        """
        args = [""] + shlex.split(arg)
        self.from_tty = from_tty

        map_offset = 0
        if 1 < len(args):
            map_offset = int(args[1], 0)

        proc = gdb.selected_inferior()
        mappings = self.__get_mappings()

        ip = int(gdb.newest_frame().read_register("pc"))
        self.__print_addr(0, ip, mappings, map_offset, None)

        curr_fp = int(gdb.newest_frame().read_register("fp"))
        depth = 1
        prev_fp = 0
        while curr_fp != 0 and prev_fp != curr_fp:
            prev_fp = curr_fp
            ret = int.from_bytes(proc.read_memory(curr_fp + 8, 8), "little")
            ip = ret - 4
            self.__print_addr(depth, ip, mappings, map_offset, curr_fp)

            curr_fp = int.from_bytes(proc.read_memory(curr_fp, 8), "little")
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

        frame = frame

        for mapping in mappings:
            if mapping.start <= ip and ip < mapping.end:
                ptr_offset = ip - mapping.start
                print(
                    f"#{depth:<2} 0x{ip:x} ({mapping.filename} + 0x{ptr_offset+map_offset:x})"
                )
                break
        else:
            print(f"#{depth:<2} 0x{ip:x} (???)")


BacktraceSwitch()

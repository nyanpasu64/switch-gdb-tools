import functools
import sys
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    import gdb


class Reload(gdb.Command):
    """reload unwind

    Reload a switch-gdb-tools Python module."""

    def __init__(self):
        super().__init__("reload", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    @override
    def invoke(self, argument: str, from_tty: bool) -> None:
        arg = argument

        # Convert to filename.
        mod = arg.strip().replace(".", "/")

        # Reload shared libraries as well as module.
        if mod != "shared":
            import_shared("shared")

        import_shared(mod)


Reload()


def read_register(register: str | gdb.RegisterDescriptor | int) -> int:
    return int(gdb.newest_frame().read_register(register))


# T = TypeVar("T")


def get[T](arr: Sequence[T], idx: int, default: T) -> T:
    if idx < len(arr):
        return arr[idx]
    return default


SUBTRACT = 0  # 4 points to the correct call site (not return address), but 0 is consistent with gdb.
# fuck it, = 0 because -4 breaks resolution of "return to exit+0"

_print = print


@dataclass
class Mapping:
    filename: str
    start: int
    end: int


def get_mappings(from_tty: bool, do_print: bool = False) -> list[Mapping]:
    print = _print
    if not do_print:
        print = (  # pyright: ignore[reportUnknownVariableType]
            lambda *args, **kwargs: None  # pyright: ignore[reportUnknownLambdaType]
        )

    lines: list[str] = gdb.execute("monitor get info", from_tty, True).split("\n")
    print("monitor get info:")
    foundStart = False

    mappings: list[Mapping] = []

    for line in lines:
        if foundStart and "0x" in line:
            print(line)
            fields = line.split()
            start = int(fields[0], 0)
            end = int(fields[2], 0)
            file = fields[3]
            mappings.append(Mapping(filename=file, start=start, end=end))
        elif line.startswith("Modules:"):
            foundStart = True

    print()
    return mappings


def print_addr(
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
        if mapping.start <= pc < mapping.end:
            pc_relative = pc - mapping.start
            print(
                f"#{depth} {frame_str}{mapping.filename} {at} 0x{pc_relative+map_offset:x}",
                end="",
            )
            break
    else:
        print(f"#{depth} {frame_str}0x{pc:x}", end="")

    addr_str = gdb.execute(f"info symbol 0x{pc:x}", to_string=True)
    if not addr_str.startswith("No symbol"):
        print(" =", addr_str.strip().replace(" in section .text", ""))
    else:
        print()

    # https://stackoverflow.com/questions/62763442/is-there-a-gdb-python-api-for-info-symbol


ELF_DEFAULT_BASE = 0x100000


def read_word(proc: gdb.Inferior, addr: gdb.Value | int) -> int:
    try:
        return int.from_bytes(proc.read_memory(addr, 8), "little")
    except Exception:
        print(f"addr=0x{int(addr):x}", file=sys.stderr)
        raise


def perr(*args, **kwargs):
    print(*args, **kwargs, file=sys.stderr)


# https://mypy.readthedocs.io/en/stable/generics.html#declaring-decorators
def print_exc[**P, T](func: Callable[P, T]) -> Callable[P, T]:
    # do you need functools.wraps?
    # https://stackoverflow.com/questions/308999/what-does-functools-wraps-do
    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return func(*args, **kwargs)
        except Exception:
            traceback.print_exc()
            raise

    return wrapper

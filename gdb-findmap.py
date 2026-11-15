from collections.abc import Sequence
from dataclasses import dataclass
import re
import shlex
import time
from typing import TYPE_CHECKING, TypeVar, override

if TYPE_CHECKING:
    import gdb

gdb.execute("set python print-stack full")


@dataclass
class Mapping:
    filename: str
    start: int
    end: int


def read_register(register: str | gdb.RegisterDescriptor | int) -> int:
    return int(gdb.newest_frame().read_register(register))


T = TypeVar("T")


def get(arr: Sequence[T], idx: int, default: T) -> T:
    if idx < len(arr):
        return arr[idx]
    return default


SUBTRACT = 0  # 4 points to the correct call site (not return address), but 0 is consistent with gdb.
# fuck it, = 0 because -4 breaks resolution of "return to exit+0"

_print = print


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
        if mapping.start <= pc and pc < mapping.end:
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
    return int.from_bytes(proc.read_memory(addr, 8), "little")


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
            except gdb.MemoryError as e:
                print("Error reading saved PC:", e)
                break
            pc = max(saved_pc - SUBTRACT, 0)  # preserve nullptr
            print_addr(depth, fp, pc, mappings, map_offset)

            try:
                fp = read_word(proc, fp)
            except gdb.MemoryError as e:
                print("Error reading parent frame:", e)
                break
            depth += 1


# register class instance
_ = BacktraceSwitch()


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


_ = PrintAddr()


class Symbols(gdb.Command):
    """Load symbols from all files, for platforms without working `share`."""

    def __init__(self) -> None:
        super().__init__("symbols", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)
        # https://stackoverflow.com/questions/74952006/setting-command-alias-through-python-api-in-gdb
        gdb.execute("alias syms = symbols")

    @override
    def invoke(self, arg: str, from_tty: bool, /):
        args = [""] + shlex.split(arg)

        mappings = get_mappings(from_tty)
        for mapping in mappings:
            try:
                gdb.execute(
                    f"symbol-file -o {mapping.start} {shlex.quote(mapping.filename)}"
                )
            except gdb.error as e:
                print(e)
            else:
                print(f"Reading symbols from {mapping.filename}...")


_ = Symbols()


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


_ = AttachToName()


del _


# --------------------------------------------------------------------------------
# previously unwind_nx.py
import gdb.unwinder
from gdb.unwinder import Unwinder


@dataclass
class FrameId:
    sp: gdb.Value
    pc: gdb.Value
    special: gdb.Value | None = None


TOP_LEVELS: set[str] = {"main", "_EntryWrap"}
# PTR = gdb.lookup_type("void").pointer()


# https://developers.redhat.com/articles/2023/06/19/debugging-gdb-create-custom-stack-winders#building_an_example_use_case-h2
class NxUnwinder(Unwinder):
    """Note: stack pointer reconstruction is wrong when unwinding past a prologue to a
    function that called alloca(). If you want locals, run `python NxUnwinder.disable_fp()`.
    """

    def __init__(self):
        super().__init__("NxUnwinder")

    fp_enabled: bool = True

    @staticmethod
    def disable_fp():
        prev = NxUnwinder.fp_enabled
        NxUnwinder.fp_enabled = False
        if prev != False:
            gdb.invalidate_cached_frames()

    @staticmethod
    def enable_fp():
        prev = NxUnwinder.fp_enabled
        NxUnwinder.fp_enabled = True
        if prev != True:
            gdb.invalidate_cached_frames()

    @override
    def __call__(self, frame: gdb.PendingFrame, /) -> gdb.UnwindInfo | None:
        print = (  # pyright: ignore[reportUnknownVariableType]
            lambda *args, **kwargs: None  # pyright: ignore[reportUnknownLambdaType]
        )

        proc = gdb.selected_inferior()
        name = frame.name()
        sp = frame.read_register("sp")  # data
        fp = frame.read_register("fp")  # data
        pc = frame.read_register("pc")  # code, .type = void (*)()
        print(f"[{frame.level()}] {name} @ {pc}")

        # typeshed error: pending_frame.name() is str | None!!!
        if frame.level() == 0 and name and re.match(r"^svc[A-Z]", name):
            # service call that's all prologue/epilogue with no stack return address
            old_pc = frame.read_register("lr")  # code

            # lmao redhat's `frame_sp` is the *saved* call-time sp except in prologue...
            # it's *not* the runtime sp.
            # `runon.S` relies on redzone that ARM64 lacks, and asm 5-6 (call and rsp
            # restoration) have a self-frame RSP, but the redhat disassembler uses the
            # *entry* RSP as the "true" one. we can copy that with fp.
            #
            # svcSleepThread and svcSendSyncRequest are just svc->ret which do not push
            # to the stack, so we can assume sp is accurate (and not have to reconstruct
            # it). could be false for other svcs but i'll fix it if it happens.

            # ...wtf, arm64 pushes the return address not to stack but a *register*,
            # then the callee pushes it to the *bottom* of its stack frame *skipping*
            # the entire local variable section, then populates the locals after

            # ~~Use `special` to avoid gdb thinking it's the same as the parent frame~~
            # not actually needed!
            btf = frame.create_unwind_info(FrameId(sp=sp, pc=pc))  # special=old_pc
            btf.add_saved_register("sp", sp)  # data
            btf.add_saved_register("x29", fp)  # data
            btf.add_saved_register("pc", old_pc)  # code
            # print(btf)
            return btf

        elif self.fp_enabled:
            # presuppose we're not in the prologue/epilogue. this should be rare since
            # apps only sleep in svc* calls. if we are in the prologue (eg. function
            # breakpoints?) we'll unwind our caller's frame instead.
            old_fp = gdb.Value(read_word(proc, fp))
            old_pc = gdb.Value(read_word(proc, int(fp) + 8))

            # it *is* possible to set sp = *after* prologue, but this might break local
            # printing?
            btf = frame.create_unwind_info(FrameId(sp=old_fp, pc=pc))  # special=old_pc

            if name in TOP_LEVELS:
                pass  # unwinding past the entry point gives gdb enough rope to hang itself on
            else:
                # this *will* be wrong if the caller ran alloca().
                # if you want locals, run `python NxUnwinder.disable_fp()`.
                btf.add_saved_register("sp", old_fp)  # data
                btf.add_saved_register("x29", old_fp)  # data
                btf.add_saved_register("pc", old_pc)  # code

            print("fp:", btf, "pc:", old_pc)
            return btf

        # terminate bt to avoid gdb internal errors
        # https://joyeecheung.github.io/blog/2026/03/24/teaching-gdb-to-unwind-v8-jit-frames-on-x64/

        return None

    @staticmethod
    def install():
        gdb.unwinder.register_unwinder(None, NxUnwinder(), replace=True)


gdb.execute("alias unwind = python NxUnwinder.install()")
gdb.execute("alias unwinder = python NxUnwinder.install()")
gdb.execute("alias install-bt = python NxUnwinder.install()")
gdb.execute("alias install-unwind = python NxUnwinder.install()")
gdb.execute("alias install-unwinder = python NxUnwinder.install()")

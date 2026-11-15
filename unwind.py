import re
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, override

if TYPE_CHECKING:
    import gdb

import gdb.unwinder
from gdb.unwinder import Unwinder


@dataclass
class FrameId:
    sp: gdb.Value
    pc: gdb.Value
    special: gdb.Value | None = None


TOP_LEVELS: set[str] = {"main", "_EntryWrap"}
# PTR = gdb.lookup_type("void").pointer()


FP = "x29"


def perr(*args, **kwargs):
    print(*args, **kwargs, file=sys.stderr)


# https://developers.redhat.com/articles/2023/06/19/debugging-gdb-create-custom-stack-winders#building_an_example_use_case-h2
class NxUnwinder(Unwinder):
    """Note: stack pointer reconstruction is wrong when unwinding past a prologue to a
    function that called alloca(). If you want locals, run `python NxUnwinder.disable_fp()`.
    """

    def __init__(self):
        super().__init__("NxUnwinder")
        self.old_pc = None
        self.old_fp = None

    fp_enabled: bool = False

    @staticmethod
    def disable():
        NxUnwinder.fp_enabled = False
        gdb.invalidate_cached_frames()

    @staticmethod
    def enable():
        NxUnwinder.fp_enabled = True
        gdb.invalidate_cached_frames()

    @override
    def __call__(self, frame: gdb.PendingFrame, /) -> gdb.UnwindInfo | None:
        # return None
        print = (  # pyright: ignore[reportUnknownVariableType]
            lambda *args, **kwargs: None  # pyright: ignore[reportUnknownLambdaType]
        )

        # Reset cache
        if frame.level() == 0:
            self.old_fp = self.old_pc = None

        proc = gdb.selected_inferior()
        name = frame.name()
        try:
            sp = frame.read_register("sp")  # data
            fp = frame.read_register("fp")  # data
            pc = frame.read_register("pc")  # code, .type = void (*)()
        except gdb.MemoryError as e:
            perr(e)
            perr(f"old_pc = {self.old_pc}, old_fp={self.old_fp}")
            # if they're 0 we have bigger problems
            if not self.old_pc or not self.old_fp:
                perr(f"old_pc = {self.old_pc}, old_fp={self.old_fp}")
                return None
            sp = fp = self.old_fp
            pc = self.old_pc

        print(f"[{frame.level()}] {name} @ {pc}")

        should_unwind = self.fp_enabled
        # if frame.level() == 0 and not name:
        #     mappings = get_mappings(False)
        #     if any(pc == m.start for m in mappings):
        #         # Your program has probably crashed. Skip frame 0 for sanity's sake.
        #         # what am i doing
        #         try:
        #             self.old_fp = gdb.Value(read_word(proc, fp))
        #             self.old_pc = gdb.Value(read_word(proc, int(fp) + 8))
        #         except gdb.MemoryError:
        #             perr(f"fp={int(fp):x}")
        #             raise

        #         sp = fp = self.old_fp
        #         pc = self.old_pc
        #         should_unwind = True

        # Unconditionally fix bt.
        # typeshed error: pending_frame.name() is str | None!!!
        if frame.level() == 0 and name and re.match(r"^svc[A-Z]", name):
            # service call that's all prologue/epilogue with no stack return address
            self.old_pc = frame.read_register("lr")  # code
            self.old_fp = fp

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
            btf.add_saved_register(FP, fp)  # data
            btf.add_saved_register("pc", self.old_pc)  # code
            # print(btf)
            return btf

        # Conditionally hand-unwind.
        elif should_unwind:
            # https://stackoverflow.com/questions/28451428/how-to-cast-type-of-gdb-value-to-int
            # This is true when running bt on initial chainload launch. There is nothing to unwind.
            if int(fp) == 0:
                perr("fp = 0, aborting unwind")
                return None

            # presuppose we're not in the prologue/epilogue. this should be rare since
            # apps only sleep in svc* calls. if we are in the prologue (eg. function
            # breakpoints?) we'll unwind our caller's frame instead.
            self.old_fp = gdb.Value(read_word(proc, fp))
            self.old_pc = gdb.Value(read_word(proc, int(fp) + 8))

            # it *is* possible to set sp = *after* prologue, but this might break local
            # printing?
            btf = frame.create_unwind_info(
                FrameId(sp=self.old_fp, pc=pc)
            )  # special=self.old_pc

            if name in TOP_LEVELS:
                pass  # unwinding past the entry point gives gdb enough rope to hang itself on
            else:
                # this *will* be wrong if the caller ran alloca().
                # if you want locals, run `python NxUnwinder.disable_fp()`.
                btf.add_saved_register("sp", self.old_fp)  # data
                btf.add_saved_register(FP, self.old_fp)  # data
                btf.add_saved_register("pc", self.old_pc)  # code

            print("fp:", btf, "pc:", self.old_pc)
            return btf

        # terminate bt (fall back to standard unwinder) to avoid gdb internal errors
        # https://joyeecheung.github.io/blog/2026/03/24/teaching-gdb-to-unwind-v8-jit-frames-on-x64/
        # https://developers.redhat.com/articles/2023/06/19/debugging-gdb-create-custom-stack-winders#:~:text=the%20unwinder%20should%20return%20None%20if%20the%20unwinder%20doesn%27t%20handle%20the%20frame
        return None


uw = NxUnwinder()
gdb.unwinder.register_unwinder(None, uw, replace=True)
gdb.invalidate_cached_frames()
# uw.enabled = False


def try_alias(cmd):
    try:
        gdb.execute(f"alias {cmd}")
    except gdb.error:
        pass


# https://doc.guix.gnu.org/gdb/latest/en/html_node/Unwinding-Frames-in-Python.html
# enable/disable unwinder
try_alias("enable-uw = python NxUnwinder.enable()")
try_alias("disable-uw = python NxUnwinder.disable()")
gdb.execute("""define reload-uw2
python
_Enabled = NxUnwinder.fp_enabled
import_shared('switch-gdb-tools/unwind.py')
NxUnwinder.fp_enabled = _Enabled
end
end""")

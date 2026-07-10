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


class BacktraceSwitch(gdb.Command):
	from_tty: bool

	"""Find memory mapping, source file and offset corresponding to address"""
	def __init__(self):
		super(BacktraceSwitch, self).__init__("bts", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)
		self.from_tty = False  # tmp

	@override
	def invoke(self, arg: str, from_tty: bool, /):
		""" bts [0x10000]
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

		"""
		define bts
		set $frame = $fp
		set $prev_frame = 0
		while $frame != 0 && $prev_frame != $frame
			set $prev_frame = $frame
			p/x ((unsigned long long *)$frame)[1]
			set $frame = ((unsigned long long *)$frame)[0]
		end
		end
		"""
		proc = gdb.selected_inferior()

		frame = int(gdb.newest_frame().read_register('fp'))
		depth = 0
		prev_frame = 0
		while frame != 0 and prev_frame != frame:
			prev_frame = frame
			self.__print_addr(depth, frame, map_offset)

			frame = int.from_bytes(proc.read_memory(frame, 8), "little")
			depth += 1
			# except MemoryError, print a nice little error code?
			# (read_memory(): memoryview).tobytes()?

	def __print_addr(self, depth: int, addr: int, map_offset: int):
		""" the user must pass in the right map offset for the file.
		if it's the wrong file it's your responsibility to catch. """
		lines: list[str] = gdb.execute("info proc mappings", self.from_tty, True).split('\n')
		foundStart = False

		for line in lines:
			if foundStart and '0x' in line:
				fields = line.split()
				start = int(fields[0], 16)
				end   = int(fields[2], 16)
				if start <= addr and addr < end:
					ptr_offset = addr - start
					file = fields[4] if len(fields) > 4 else "<anonymous>"
					print("Mapping:")
					print(f"#{depth:<2} 0x{addr:x} ({file}+0x{ptr_offset+map_offset:x})")
					break
			elif line.startswith("Modules:"):
				foundStart = True
		else:
			print(f"#{depth:<2} 0x{addr:x} (???)")


BacktraceSwitch()

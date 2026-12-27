"""Read process facts and process memory through Volatility."""

from __future__ import annotations

import datetime
import logging
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.linux import pslist, sockstat

from .model import Descriptor, Process

vollog = logging.getLogger(__name__)

MAX_ARGUMENTS = 2 * 1024 * 1024
MAX_DESCRIPTORS = 1024 * 1024
RUN_LIMIT = 64 * 1024 * 1024
RUN_OVERLAP = 8 * 1024 * 1024  # longest message that is safe from a cut
FMODE_READ = 1
FMODE_WRITE = 2

READ_ERRORS = (exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError, ValueError, OverflowError)


def _read_strings(layer: interfaces.layers.DataLayerInterface, start: int, end: int) -> Optional[List[str]]:
    """Read a block of zero terminated strings. None means it is not in memory."""
    size = end - start
    if size == 0:
        return []
    if not 0 < size <= MAX_ARGUMENTS:
        return None
    first = next(_mapped(layer, start, size), None)
    data = bytes(layer.read(*first)) if first and first[0] == start else b""
    if not data:
        return None
    strings = data.split(b"\0")
    # The last piece is empty after a terminator and cut off otherwise.
    strings.pop()
    return [item.decode("utf-8", "replace") for item in strings]


def _mapped(layer: Any, start: int, size: int) -> Iterator[Tuple[int, int]]:
    """Yield the readable stretches of a range, joined where they touch."""
    current: Optional[Tuple[int, int]] = None
    for offset, _, _, length, _ in _pages(layer, start, size):
        if current and current[0] + current[1] == offset:
            current = (current[0], current[1] + length)
        else:
            if current:
                yield current
            current = (offset, length)
    if current:
        yield current


def _pages(layer: Any, start: int, size: int) -> Iterator[Tuple[int, int, int, int, str]]:
    # Accessors live in the lower half, and vsyscall is not process memory.
    if start < 0 or start + size > layer.maximum_address:
        return
    yield from layer.mapping(start, size, ignore_errors=True)


class ProcessReader:
    """Collects everything the detection rules need, one process at a time."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel: str) -> None:
        self.context = context
        self.kernel = kernel
        self.module = context.modules[kernel]
        self.tasks: Dict[int, Any] = {}
        self.boot_fraction: Optional[datetime.timedelta] = None
        self.socket_operations = self.module.object_from_symbol("socket_file_ops").vol.offset

    def read_all(self, progress: Optional[Callable[[float, str], None]] = None) -> Dict[int, Process]:
        tasks = list(pslist.PsList.list_tasks(self.context, self.kernel))
        processes = {}
        for number, task in enumerate(tasks):
            if progress:
                progress(100.0 * number / len(tasks), "Reading processes")
            try:
                process = self._read(task)
            except READ_ERRORS as error:
                vollog.warning("Skipping an unreadable process: %s", error)
                continue
            self.tasks[process.pid] = task
            processes[process.pid] = process
        return processes

    def _read(self, task: Any) -> Process:
        pid = int(task.tgid)
        comm = utility.array_to_string(task.comm)
        notes: List[str] = []
        arguments: List[str] = []
        environment: Dict[str, str] = {}
        executable = None
        kernel_thread = bool(task.is_kernel_thread)
        if not kernel_thread and task.mm:
            layer = self.layer(task)
            if layer is None:
                notes.append("no page tables")
            else:
                read = _read_strings(layer, int(task.mm.arg_start), int(task.mm.arg_end))
                if read is None:
                    notes.append("arguments not in memory")
                arguments = read or []
                variables = _read_strings(layer, int(task.mm.env_start), int(task.mm.env_end))
                if variables is None:
                    notes.append("environment not in memory")
                for item in variables or []:
                    name, separator, value = item.partition("=")
                    if separator and name:
                        environment.setdefault(name, value)
            executable = self._executable(task)
        return Process(
            pid=pid,
            parent=int(task.get_parent_pid()),
            comm=comm,
            arguments=tuple(arguments),
            environment=environment,
            executable=executable,
            user=self._user(task),
            started=self._started(task),
            descriptors=() if kernel_thread else tuple(self._descriptors(task)),
            notes=tuple(notes),
            kernel_thread=kernel_thread,
        )

    def layer(self, task: Any) -> Any:
        try:
            name = task.add_process_layer()
        except READ_ERRORS:
            return None
        return self.context.layers[name] if name else None

    @staticmethod
    def _user(task: Any) -> Optional[int]:
        try:
            return int(task.cred.uid)
        except (*READ_ERRORS, TypeError):
            return None

    def _started(self, task: Any) -> Optional[datetime.datetime]:
        """Start time of a process, with the precision needed to order events.

        Volatility cuts the boot time to whole seconds to agree with ps, which
        makes every start time up to a second too early. That can put a process
        before the call that started it, so the fraction is added back.
        """
        try:
            if self.boot_fraction is None:
                boot = task.get_boottime(root_time_namespace=True)
                self.boot_fraction = datetime.timedelta(microseconds=boot.microsecond if boot else 0)
            started: Optional[datetime.datetime] = task.get_create_time()
            return started + self.boot_fraction if started else None
        except (*READ_ERRORS, TypeError):
            return None

    def _executable(self, task: Any) -> Optional[str]:
        try:
            if not task.mm.exe_file:
                return None
            path = linux.LinuxUtilities.path_for_file(self.context, task, task.mm.exe_file)
            return str(path) if path else None
        except (*READ_ERRORS, TypeError):
            return None

    def _descriptors(self, task: Any) -> Iterator[Descriptor]:
        """Walk the table of open files.

        Volatility has a helper for this, but it names every pipe and socket by
        searching the whole symbol table, which takes minutes on a busy host.
        """
        try:
            table, count = task.files.get_fds(), int(task.files.get_max_fds())
        except READ_ERRORS:
            return
        if not table or not 0 < count <= MAX_DESCRIPTORS:
            return
        subtype = task.vol.type_name.split(constants.BANG)[0] + constants.BANG + "file"
        files = utility.array_of_pointers(table, count=count, subtype=subtype, context=self.context)
        handlers = None
        for number in range(count):
            try:
                file = files[number]
                if not file or not file.is_readable():
                    continue
                if int(file.f_op) == self.socket_operations:
                    if handlers is None:
                        handlers = sockstat.SockHandlers(self.context, self.kernel, task)
                    yield self._socket(task, handlers, number, file)
                else:
                    descriptor = self._file(task, number, file)
                    if descriptor:
                        yield descriptor
            except (*READ_ERRORS, TypeError):
                continue

    def _file(self, task: Any, number: int, file: Any) -> Optional[Descriptor]:
        mode = int(file.f_mode)
        readable, writable = bool(mode & FMODE_READ), bool(mode & FMODE_WRITE)
        inode = file.get_inode()
        kind = inode.get_inode_type() if inode else None
        if kind == "FIFO":
            moment = inode.get_modification_time()
            return Descriptor(
                number, "pipe", identity=int(inode.vol.offset), readable=readable, writable=writable,
                last_write=moment if isinstance(moment, datetime.datetime) else None,
            )
        if kind == "REG":
            path = linux.LinuxUtilities.path_for_file(self.context, task, file)
            return Descriptor(number, "file", path=str(path or ""), readable=readable, writable=writable)
        return None

    def _socket(self, task: Any, handlers: Any, number: int, file: Any) -> Descriptor:
        inode = file.get_inode()
        container = linux.LinuxUtilities.container_of(int(inode.vol.offset), "socket_alloc", "vfs_inode", self.module)
        if container is None or not container.socket.sk:
            raise ValueError("socket without a sock")
        sock = container.socket.sk.dereference()
        family = str(sock.get_family())
        specific, stat, _ = handlers.process_sock(sock)
        source, source_port, target, target_port, state = stat
        if family == "AF_UNIX":
            return Descriptor(number, "unix", path=str(source or ""), identity=int(source_port or 0),
                              peer=int(target_port or 0), readable=True, writable=True, state=str(state))
        if family in ("AF_INET", "AF_INET6"):
            return Descriptor(
                number, "inet", readable=True, writable=True,
                protocol=str(specific.get_protocol()), state=str(state),
                local=(_address(source), int(source_port or 0)),
                remote=(_address(target), int(target_port or 0)),
                network=int(task.nsproxy.net_ns.get_inode()),
            )
        return Descriptor(number, "other")

    def runs(self, pid: int) -> Iterator[Tuple[int, bytes]]:
        """Yield (address, data) for the private memory of a process.

        Only pages that are present are read, and data never spans a gap. Read
        only file mappings hold program code, so they are skipped.
        """
        task = self.tasks[pid]
        layer = self.layer(task)
        if layer is None:
            return
        pending: Optional[Tuple[int, int]] = None
        for start, size in self._areas(task):
            for address, length in _mapped(layer, start, size):
                if pending and pending[0] + pending[1] == address:
                    pending = (pending[0], pending[1] + length)
                    continue
                if pending:
                    yield from self._blocks(layer, *pending)
                pending = (address, length)
        if pending:
            yield from self._blocks(layer, *pending)

    @staticmethod
    def _areas(task: Any) -> Iterator[Tuple[int, int]]:
        areas = task.mm.get_vma_iter()
        while True:
            try:
                area = next(areas)
            except (StopIteration, *READ_ERRORS):
                return
            try:
                start, end = int(area.vm_start), int(area.vm_end)
                private = not area.vm_file or "w" in area.get_protection()
            except READ_ERRORS:
                continue
            if private and end > start:
                yield start, end - start

    @staticmethod
    def _blocks(layer: Any, start: int, size: int) -> Iterator[Tuple[int, bytes]]:
        """Split very large stretches, repeating the seam so nothing is cut."""
        position = start
        end = start + size
        while position < end:
            length = min(RUN_LIMIT, end - position)
            try:
                yield position, layer.read(position, length)
            except exceptions.InvalidAddressException as error:
                vollog.debug("Cannot read 0x%x: %s", position, error)
            if position + length >= end:
                return
            position += length - RUN_OVERLAP


def _address(value: Any) -> str:
    text = str(value) if value is not None else ""
    # Show IPv4 in IPv6 the way the peer sees it, so both ends compare equal.
    return text[7:] if text.lower().startswith("::ffff:") and "." in text else text

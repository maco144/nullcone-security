"""artifact_scanner: static "would loading this execute code?" checks for artifacts.

STDLIB ONLY. The Claude Code guard hook vendors this exact file, so it must never
import nullcone, numpy, torch, httpx or anything outside the standard library.

Nothing here executes or unpickles input. Pickles are walked with pickletools.genops
while a simulated stack and memo resolve the operands of STACK_GLOBAL.

Verdicts rank MALICIOUS > SUSPICIOUS > UNCHECKED > CLEAN. A stream that is
truncated or does not parse is MALICIOUS: pickle executes while it reads, so
"could not finish reading it" is not evidence of safety.
"""
from __future__ import annotations

import _compat_pickle
import ast
import bisect
import builtins
import bz2
import contextvars
import copyreg
import errno
import functools
import gzip
import hashlib
import importlib.util
import io
import lzma
import marshal
import os
import pickletools
import posixpath
import re
import stat
import struct
import tarfile
import time
import warnings
import zipfile
import zlib
from dataclasses import asdict, dataclass, field

def _open_regular(path, *, follow: bool = True):
    """The ONE way this module opens an attacker-controlled path for reading. lstat/stat first and
    require a regular file (a FIFO, socket or device is OSError, which every caller already treats
    as unreadable and fails closed), then os.open(O_NONBLOCK, plus O_NOFOLLOW when `follow` is
    False), then fstat the descriptor again (the path may have been swapped), then hand back a
    binary file object. Never blocks on a FIFO."""
    st = os.stat(path) if follow else os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, "not a regular file", os.fspath(path))
    # O_BINARY: on Windows os.open defaults to text mode (CRLF translation, ^Z as EOF), which would make the
    # scanner read different bytes than the loader does
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    if not follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", os.fspath(path))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


MALICIOUS, SUSPICIOUS, UNCHECKED, CLEAN = "MALICIOUS", "SUSPICIOUS", "UNCHECKED", "CLEAN"
_RANK = {CLEAN: 0, UNCHECKED: 1, SUSPICIOUS: 2, MALICIOUS: 3}

# --- whole-scan deadline -------------------------------------------------------------------------
# Every public entry takes `deadline` (seconds of monotonic wall clock for the WHOLE call; None means
# DEFAULT_DEADLINE, and DEFAULT_DEADLINE None means unbounded: CLI/REST). The guard hook passes ~0.15.
# Long loops tick the shared budget; on expiry the scan stops, every finding already made is kept
# (MALICIOUS stays MALICIOUS) and the verdict is floored at UNCHECKED "scan deadline reached (<where>)".
# A public entry called inside another (scan_path -> scan_file) shares the caller's deadline.
DEFAULT_DEADLINE: float | None = None
_DL_EVERY = 1024   # ticks between clock reads


class _DeadlineHit(BaseException):
    """The scan deadline passed. BaseException so no `except Exception` in a scanner swallows it;
    never escapes a public entry."""


class _Deadline:
    __slots__ = ("end", "expired", "where", "n")

    def __init__(self, end: float):
        self.end, self.expired, self.where, self.n = end, False, None, 0


_DL: contextvars.ContextVar = contextvars.ContextVar("artifact_scanner_deadline", default=None)


def _dl_expired(where: str) -> bool:
    """Read the clock now. True (and the first `where` recorded) once the deadline has passed."""
    d = _DL.get()
    if d is None:
        return False
    if not d.expired:
        if time.monotonic() < d.end:
            return False
        d.expired = True
    if d.where is None:
        d.where = where
    return True


def _dl_check(where: str) -> None:
    if _dl_expired(where):
        raise _DeadlineHit(where)


def _dl_tick(where: str, n: int = 1) -> None:
    """Amortised check for hot loops: the clock is read once per _DL_EVERY units of work."""
    d = _DL.get()
    if d is None:
        return
    d.n += n
    if d.n < _DL_EVERY and not d.expired:
        return
    d.n = 0
    _dl_check(where)


# ast.parse / compile() cannot be interrupted, so with a deadline set, input that cannot finish in the time
# left is not handed to them at all. Rates are worst shapes measured, with margin: ast.parse <= 1.9 us/B
# below ~21 KiB (superlinear beyond: 6.6 us/B at 1 MiB, hence the hard cap); compile() of nested lambdas
# whose innermost body uses every outer argument 33.7 us/B (symbol tables + closure cells).
_PARSE_S_PER_BYTE = 3e-6
_PARSE_MAX_BYTES = 256 * 1024
_COMPILE_S_PER_BYTE = 50e-6


_COMPILE_FLAT_DEPTH = 16   # scope nesting up to which compile() costs about what ast.parse does (stdlib <= 4)
_SCOPE_NODES = (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ListComp, ast.SetComp,
                ast.DictComp, ast.GeneratorExp)


def _scope_depth(tree) -> int:
    """Deepest nesting of scopes (functions, lambdas, classes, comprehensions) in `tree`."""
    best, todo = 0, [(tree, 0)]
    while todo:
        _dl_tick("pyc scope depth")
        node, d = todo.pop()
        if isinstance(node, _SCOPE_NODES):
            d += 1
            if d > best:
                best = d
        todo.extend((c, d) for c in ast.iter_child_nodes(node))
    return best


def _dl_too_large(n: int, per_byte: float = _PARSE_S_PER_BYTE, cap: int | None = _PARSE_MAX_BYTES) -> str | None:
    """With a deadline set: a reason when `n` bytes cannot be parsed (or compiled) in the time left."""
    d = _DL.get()
    if d is None:
        return None
    if (cap is None or n <= cap) and n * per_byte <= d.end - time.monotonic():
        return None
    return f"too large to parse within the deadline ({n} bytes)"


class _Scope:
    """One public entry's view of the deadline. `floor(res)` marks a result the deadline cut short."""

    def __init__(self, deadline):
        self.deadline = deadline

    def __enter__(self):
        outer = _DL.get()
        self.tok, self.saved = None, None
        dl = self.deadline
        if dl is None and outer is None:
            dl = DEFAULT_DEADLINE   # a nested entry with no deadline of its own shares the caller's
        end = None if dl is None else time.monotonic() + max(0.0, float(dl))
        if outer is not None and (end is None or outer.end <= end):
            self.d = outer
            self.saved, outer.where = outer.where, None
        elif end is not None:
            self.d = _Deadline(end)
            self.tok = _DL.set(self.d)
        else:
            self.d = None
        return self

    def hit(self) -> bool:
        return self.d is not None and self.d.where is not None

    def floor(self, res) -> None:
        if self.hit():
            for r in (res if isinstance(res, list) else [res]):
                r.raise_to(UNCHECKED, f"scan deadline reached ({self.d.where})", pin=True, floor=True)

    def __exit__(self, *exc):
        if self.tok is not None:
            _DL.reset(self.tok)
        elif self.d is not None:
            if self.saved is not None:
                self.d.where = self.saved
        return False


def _dl_past() -> bool:
    """True once the deadline has passed. Unlike _dl_expired it records nothing, so it can never floor a verdict:
    the sha256 is for corpus lookup, and a hash the clock cut short is just absent (None)."""
    d = _DL.get()
    return d is not None and (d.expired or time.monotonic() >= d.end)


_SHA_BYTES_PER_S = 5e8   # conservative sha256 + read rate; the hash only runs when it fits in half the time left


def _sha_fits(n: int) -> bool:
    d = _DL.get()
    return d is None or n / _SHA_BYTES_PER_S <= (d.end - time.monotonic()) / 2


def _sha256(data) -> str | None:
    """sha256 in 4 MiB slices; None when it will not fit the deadline (never changes the verdict)."""
    if not _sha_fits(len(data)):
        return None
    h, mv = hashlib.sha256(), memoryview(data)
    for i in range(0, len(mv), 4 << 20):
        if _dl_past():
            return None
        h.update(mv[i:i + (4 << 20)])
    return h.hexdigest()

# Opcodes (not bytes) at which a stream is cut off. FINAL (T6b): 10 x the largest data.pkl in
# 25 top-download HF repos (44,874 ops, an ultralytics .pt; see research/artifact_armor_benign_eval.md).
# At this cap the slowest op-bound shapes (1 KiB BINUNICODE8, distinct STACK_GLOBALs, ~1.5 us/op) run
# ~0.7 s, so the deadline, not the cap, is what bounds time: over-deadline is UNCHECKED. Byte-bound
# streams (fat opcodes up to MAX_FILE_BYTES) are bounded by the deadline too.
MAX_PICKLE_OPS = 448_740

# Entry forms: "module" (that module and all submodules) or "module.name".
DANGEROUS_GLOBALS = frozenset({
    "os", "posix", "nt", "subprocess", "_posixsubprocess", "_winapi", "socket", "pty",
    "ctypes", "_ctypes", "runpy", "importlib", "marshal", "webbrowser", "shutil", "sys",
    "pickle", "_pickle",
    "builtins.exec", "builtins.eval", "builtins.compile", "builtins.__import__",
    "builtins.getattr", "builtins.open", "builtins.breakpoint",
    "types.CodeType", "types.FunctionType",
    "pkgutil.resolve_name", "operator.attrgetter", "operator.methodcaller",
    "_operator.attrgetter", "_operator.methodcaller",
    "builtins.setattr", "builtins.vars", "builtins.globals",
    "io.open", "_io.open", "code", "asyncio", "multiprocessing",
    "numpy.testing._private.utils.runstring",
    # T6e: constructors / openers whose CALL writes or truncates a file, binds a socket or opens a connection. Under
    # IPC a SUSPICIOUS verdict is silent, so `zipfile.ZipFile(<any writable path>, 'w')` over a Queue truncated it.
    "_io.FileIO", "io.FileIO", "zipfile.ZipFile", "zipfile.PyZipFile", "tarfile.TarFile", "tarfile.open",
    "logging.FileHandler", "logging.basicConfig", "logging.handlers", "logging.config",
    "sqlite3.connect", "sqlite3.Connection", "_sqlite3.connect", "_sqlite3.Connection",
    "socketserver.BaseServer", "socketserver.TCPServer", "socketserver.UDPServer", "socketserver.UnixStreamServer",
    "socketserver.UnixDatagramServer", "socketserver.ThreadingTCPServer", "socketserver.ThreadingUDPServer",
    "socketserver.ForkingTCPServer", "socketserver.ForkingUDPServer", "socketserver.ThreadingUnixStreamServer",
    "socketserver.ThreadingUnixDatagramServer", "socketserver.ForkingUnixStreamServer",
    "socketserver.ForkingUnixDatagramServer", "http.server.HTTPServer", "http.server.ThreadingHTTPServer",
    "gzip.open", "gzip.GzipFile", "bz2.open", "bz2.BZ2File", "lzma.open", "lzma.LZMAFile", "codecs.open",
    "mmap.mmap", "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.OpenerDirector",
    "urllib.request.build_opener", "http.client.HTTPConnection", "http.client.HTTPSConnection",
    "ftplib", "smtplib", "poplib", "imaplib", "telnetlib",
    # T6e round 1: whole modules. tempfile._TemporaryFileCloser(None, <path>) DELETES the path when collected;
    # shelve / dbm (all submodules) create or truncate; mailbox creates files and dirs; _pyio is a second io;
    # zipapp / uu / compileall write; xmlrpc.server / wsgiref.simple_server bind; nntplib connects; faulthandler
    # (dump_traceback_later(exit=True)) and resource (setrlimit) take the process down.
    "tempfile", "shelve", "dbm", "_pyio", "nntplib", "mailbox", "zipapp", "uu", "compileall",
    "xmlrpc.server", "wsgiref.simple_server", "faulthandler", "resource",
})

_MAX_DANGEROUS_LEN = max(map(len, DANGEROUS_GLOBALS))
# A module re-exports what it imports (`tempfile._os` is os, `pydoc.pkgutil` is pkgutil, `inspect.builtins` is
# builtins), so a dotted NAME is re-rooted at each component and checked against the whole of DANGEROUS_GLOBALS
# (one list). A component alone (the last one: the module object itself) is dangerous when it is a whole-module
# entry or has a module.function entry: builtins, types, operator, pkgutil, io ... but not numpy, whose only entry
# is deep (`numpy.testing._private.utils.runstring`): `Tensor.numpy` is a method, not a module re-export.
_FIRST_SEGMENTS = frozenset(e.split(".", 1)[0] for e in DANGEROUS_GLOBALS)
_ALONE_MODULES = frozenset(e.split(".", 1)[0] for e in DANGEROUS_GLOBALS if e.count(".") <= 1)
# A global name past these bounds is not judged: MALICIOUS (exec class, never excused). Not SUSPICIOUS: a long
# attribute cycle (`posixpath.os.path.os.path. ... .system`) really resolves to something dangerous.
MAX_GLOBAL_NAME_CHARS = 1024
MAX_GLOBAL_NAME_PARTS = 64


def _name_too_long(full: str) -> bool:
    return len(full) > MAX_GLOBAL_NAME_CHARS or full.count(".", 0, MAX_GLOBAL_NAME_CHARS + 1) >= MAX_GLOBAL_NAME_PARTS


def _reroots(name: str):
    """(cand, end) for each component of `name`, raw and (if it has leading underscores) stripped: `_os` -> os.
    `end` is where the component ends in `name`. Checks the deadline once per component."""
    start, n = 0, len(name)
    while start <= n:
        _dl_tick("global name re-root")
        end = name.find(".", start)
        if end == -1:
            end = n
        raw = name[start:end]
        if raw:
            yield raw, end
            if raw.startswith("_") and raw.lstrip("_"):
                yield raw.lstrip("_"), end
        start = end + 1


# A py2 module name pickle remaps (`cPickle` -> pickle) is re-rooted through IMPORT_MAPPING, because a py3
# attribute of that name is a compat shim for the module (`six.moves.cPickle`). Not when the name is ALSO a public
# attribute of the module it maps to: `StringIO` -> io, but `io.StringIO` / `_io.StringIO` is the class, and an
# attribute named StringIO is that class, not the io module. Only targets dangerous for SOME members (io, builtins)
# can be shadowed; a whole-module target (pickle, subprocess) is dangerous whatever attribute the name is.
_COMPAT_SHADOWED = frozenset(k for k, v in _compat_pickle.IMPORT_MAPPING.items()
                             if k in {"io": vars(io), "builtins": vars(builtins)}.get(v, ()))


def _reexported_module(name: str) -> str | None:
    """A description of the dangerous object a dotted NAME reaches by re-rooting at one of its components (raw or
    with leading underscores stripped: `_os` -> os), else None. Protocol-agnostic: text GLOBAL / INST walk dots
    too at protocol >= 4, and a load that cannot walk them fails anyway, so every form is judged the same.
    The module path itself is not checked here: it is imported, so a dangerous submodule there is _is_dangerous's.
    Linear in len(name): only a component that can start an entry is re-rooted, and the rest it is checked with
    is cut past the longest entry (_dotted_prefix_in never looks further). Callers cap the name first."""
    for cand, end in _reroots(name):
        root = (cand if cand in _COMPAT_SHADOWED else _compat_pickle.IMPORT_MAPPING.get(cand, cand)).split(".", 1)[0]
        if cand not in _FIRST_SEGMENTS and root not in _FIRST_SEGMENTS:
            continue
        rest = name[end + 1:end + 2 + _MAX_DANGEROUS_LEN]
        if not rest:
            if cand in _ALONE_MODULES or root in _ALONE_MODULES:
                return f"module {cand}"
            continue
        hit = _is_dangerous(cand, rest)
        if hit:
            return f"{cand}.{rest}" if hit == f"{cand}.{rest}" else f"{cand}.{rest} (matches {hit})"
    return None


# BEGIN generated by scripts/gen_reexport_aliases.py
# generated by scripts/gen_reexport_aliases.py on Python 3.12.3
# alias (module.attr[.attr]) -> the DANGEROUS_GLOBALS object it IS. Regenerate, never hand-edit.
_REEXPORT_ALIASES = {
    '_collections_abc.FunctionType': 'types.FunctionType',
    '_frozen_importlib._bootstrap_external': 'importlib._bootstrap_external',
    '_frozen_importlib._bootstrap_external._bootstrap': 'importlib._bootstrap',
    '_frozen_importlib._bootstrap_external._code_type': 'types.CodeType',
    '_frozen_importlib_external._bootstrap': 'importlib._bootstrap',
    '_frozen_importlib_external._bootstrap._bootstrap_external': 'importlib._bootstrap_external',
    '_frozen_importlib_external._code_type': 'types.CodeType',
    '_socket.gaierror': 'socket.gaierror',
    '_socket.herror': 'socket.herror',
    'bz2._builtin_open': 'io.open',
    'cgi.tempfile._rmtree': 'shutil.rmtree',
    'cgitb.inspect.attrgetter': 'operator.attrgetter',
    'cgitb.tempfile._rmtree': 'shutil.rmtree',
    'cgitb.tokenize._builtin_open': 'io.open',
    'collections._collections_abc.FunctionType': 'types.FunctionType',
    'concurrent.futures._base.types.LambdaType': 'types.FunctionType',
    'concurrent.futures.process.mp': 'multiprocessing',
    'concurrent.futures.process.mp.Array': 'multiprocessing.Array',
    'concurrent.futures.process.mp.AuthenticationError': 'multiprocessing.AuthenticationError',
    'concurrent.futures.process.mp.Barrier': 'multiprocessing.Barrier',
    'concurrent.futures.process.mp.BoundedSemaphore': 'multiprocessing.BoundedSemaphore',
    'concurrent.futures.process.mp.BufferTooShort': 'multiprocessing.BufferTooShort',
    'concurrent.futures.process.mp.Condition': 'multiprocessing.Condition',
    'concurrent.futures.process.mp.Event': 'multiprocessing.Event',
    'concurrent.futures.process.mp.JoinableQueue': 'multiprocessing.JoinableQueue',
    'concurrent.futures.process.mp.Lock': 'multiprocessing.Lock',
    'concurrent.futures.process.mp.Manager': 'multiprocessing.Manager',
    'concurrent.futures.process.mp.Pipe': 'multiprocessing.Pipe',
    'concurrent.futures.process.mp.Pool': 'multiprocessing.Pool',
    'concurrent.futures.process.mp.Process': 'multiprocessing.Process',
    'concurrent.futures.process.mp.ProcessError': 'multiprocessing.ProcessError',
    'concurrent.futures.process.mp.Queue': 'multiprocessing.Queue',
    'concurrent.futures.process.mp.RLock': 'multiprocessing.RLock',
    'concurrent.futures.process.mp.RawArray': 'multiprocessing.RawArray',
    'concurrent.futures.process.mp.RawValue': 'multiprocessing.RawValue',
    'concurrent.futures.process.mp.Semaphore': 'multiprocessing.Semaphore',
    'concurrent.futures.process.mp.SimpleQueue': 'multiprocessing.SimpleQueue',
    'concurrent.futures.process.mp.TimeoutError': 'multiprocessing.TimeoutError',
    'concurrent.futures.process.mp.Value': 'multiprocessing.Value',
    'concurrent.futures.process.mp.active_children': 'multiprocessing.active_children',
    'concurrent.futures.process.mp.allow_connection_pickling': 'multiprocessing.allow_connection_pickling',
    'concurrent.futures.process.mp.connection': 'multiprocessing.connection',
    'concurrent.futures.process.mp.context': 'multiprocessing.context',
    'concurrent.futures.process.mp.cpu_count': 'multiprocessing.cpu_count',
    'concurrent.futures.process.mp.current_process': 'multiprocessing.current_process',
    'concurrent.futures.process.mp.dummy': 'multiprocessing.dummy',
    'concurrent.futures.process.mp.forkserver': 'multiprocessing.forkserver',
    'concurrent.futures.process.mp.freeze_support': 'multiprocessing.freeze_support',
    'concurrent.futures.process.mp.get_all_start_methods': 'multiprocessing.get_all_start_methods',
    'concurrent.futures.process.mp.get_context': 'multiprocessing.get_context',
    'concurrent.futures.process.mp.get_logger': 'multiprocessing.get_logger',
    'concurrent.futures.process.mp.get_start_method': 'multiprocessing.get_start_method',
    'concurrent.futures.process.mp.heap': 'multiprocessing.heap',
    'concurrent.futures.process.mp.log_to_stderr': 'multiprocessing.log_to_stderr',
    'concurrent.futures.process.mp.managers': 'multiprocessing.managers',
    'concurrent.futures.process.mp.parent_process': 'multiprocessing.parent_process',
    'concurrent.futures.process.mp.pool': 'multiprocessing.pool',
    'concurrent.futures.process.mp.popen_fork': 'multiprocessing.popen_fork',
    'concurrent.futures.process.mp.popen_forkserver': 'multiprocessing.popen_forkserver',
    'concurrent.futures.process.mp.popen_spawn_posix': 'multiprocessing.popen_spawn_posix',
    'concurrent.futures.process.mp.process': 'multiprocessing.process',
    'concurrent.futures.process.mp.queues': 'multiprocessing.queues',
    'concurrent.futures.process.mp.reducer': 'multiprocessing.reducer',
    'concurrent.futures.process.mp.reduction': 'multiprocessing.reducer',
    'concurrent.futures.process.mp.resource_sharer': 'multiprocessing.resource_sharer',
    'concurrent.futures.process.mp.resource_tracker': 'multiprocessing.resource_tracker',
    'concurrent.futures.process.mp.set_executable': 'multiprocessing.set_executable',
    'concurrent.futures.process.mp.set_forkserver_preload': 'multiprocessing.set_forkserver_preload',
    'concurrent.futures.process.mp.set_start_method': 'multiprocessing.set_start_method',
    'concurrent.futures.process.mp.shared_memory': 'multiprocessing.shared_memory',
    'concurrent.futures.process.mp.sharedctypes': 'multiprocessing.sharedctypes',
    'concurrent.futures.process.mp.spawn': 'multiprocessing.spawn',
    'concurrent.futures.process.mp.synchronize': 'multiprocessing.synchronize',
    'concurrent.futures.process.mp.util': 'multiprocessing.util',
    'concurrent.futures.thread.types.LambdaType': 'types.FunctionType',
    'contextlib._collections_abc.FunctionType': 'types.FunctionType',
    'csv.types.LambdaType': 'types.FunctionType',
    'dataclasses.FunctionType': 'types.FunctionType',
    'dataclasses.inspect.attrgetter': 'operator.attrgetter',
    'dataclasses.types.LambdaType': 'types.FunctionType',
    'dis.types.LambdaType': 'types.FunctionType',
    'doctest.inspect.attrgetter': 'operator.attrgetter',
    'email.generator.random._urandom': 'os.urandom',
    'email.utils.random._urandom': 'os.urandom',
    'encodings.bz2_codec.bz2._builtin_open': 'io.open',
    'enum.bltns': 'builtins',
    'enum.bltns.breakpoint': 'builtins.breakpoint',
    'enum.bltns.getattr': 'builtins.getattr',
    'enum.bltns.globals': 'builtins.globals',
    'enum.bltns.setattr': 'builtins.setattr',
    'enum.bltns.vars': 'builtins.vars',
    'fnmatch.posixpath._path_normpath': 'posix._path_normpath',
    'http.client.ssl.create_connection': 'socket.create_connection',
    'http.cookies.types.LambdaType': 'types.FunctionType',
    'http.server.posixpath._path_normpath': 'posix._path_normpath',
    'imghdr.PathLike': 'os.PathLike',
    'inspect.attrgetter': 'operator.attrgetter',
    'inspect.enum.bltns': 'builtins',
    'inspect.tokenize._builtin_open': 'io.open',
    'inspect.types.LambdaType': 'types.FunctionType',
    'linecache.tokenize._builtin_open': 'io.open',
    'locale._collections_abc.FunctionType': 'types.FunctionType',
    'mimetypes.posixpath._path_normpath': 'posix._path_normpath',
    'nntplib.ssl.create_connection': 'socket.create_connection',
    'pathlib.posixpath._path_normpath': 'posix._path_normpath',
    'pdb.inspect.attrgetter': 'operator.attrgetter',
    'pdb.tokenize._builtin_open': 'io.open',
    'pickletools.decode_long': 'pickle.decode_long',
    'pipes.tempfile._rmtree': 'shutil.rmtree',
    'pkgutil.zipimport._bootstrap': 'importlib._bootstrap',
    'pkgutil.zipimport._bootstrap_external': 'importlib._bootstrap_external',
    'pkgutil.zipimport._code_type': 'types.CodeType',
    'plistlib.enum.bltns': 'builtins',
    'posixpath._path_normpath': 'posix._path_normpath',
    'pprint._dataclasses.FunctionType': 'types.FunctionType',
    'pprint._types.LambdaType': 'types.FunctionType',
    'py_compile.enum.bltns': 'builtins',
    'pydoc.inspect.attrgetter': 'operator.attrgetter',
    'pydoc.tokenize._builtin_open': 'io.open',
    'queue.types.LambdaType': 'types.FunctionType',
    'random._urandom': 'os.urandom',
    're.enum.bltns': 'builtins',
    'rlcompleter.inspect.attrgetter': 'operator.attrgetter',
    'shelve.Pickler': 'pickle.Pickler',
    'shelve.Unpickler': 'pickle.Unpickler',
    'sqlite3.dbapi2.Connection': 'sqlite3.Connection',
    'sqlite3.dbapi2.connect': 'sqlite3.connect',
    'ssl.create_connection': 'socket.create_connection',
    'statistics.random._urandom': 'os.urandom',
    'tabnanny.tokenize._builtin_open': 'io.open',
    'tarfile.bltn_open': 'io.open',
    'tempfile._rmtree': 'shutil.rmtree',
    'tempfile._types.LambdaType': 'types.FunctionType',
    'timeit._globals': 'builtins.globals',
    'tokenize._builtin_open': 'io.open',
    'trace.inspect.attrgetter': 'operator.attrgetter',
    'trace.tokenize._builtin_open': 'io.open',
    'types.LambdaType': 'types.FunctionType',
    'typing.types.LambdaType': 'types.FunctionType',
    'unittest.async_case.inspect.attrgetter': 'operator.attrgetter',
    'unittest.case.types.LambdaType': 'types.FunctionType',
    'unittest.loader.types.LambdaType': 'types.FunctionType',
    'unittest.mock.CodeType': 'types.CodeType',
    'unittest.mock.inspect.attrgetter': 'operator.attrgetter',
    'unittest.mock.iscoroutinefunction': 'asyncio.iscoroutinefunction',
    'urllib.parse.types.LambdaType': 'types.FunctionType',
    'urllib.request._randombytes': 'os.urandom',
    'urllib.request.ssl.create_connection': 'socket.create_connection',
    'urllib.request.tempfile._rmtree': 'shutil.rmtree',
    'urllib.response.tempfile._rmtree': 'shutil.rmtree',
    'venv.types.LambdaType': 'types.FunctionType',
    'weakref._collections_abc.FunctionType': 'types.FunctionType',
    'wsgiref.simple_server.HTTPServer': 'http.server.HTTPServer',
    'wsgiref.util.posixpath._path_normpath': 'posix._path_normpath',
    'zipfile._path.posixpath._path_normpath': 'posix._path_normpath',
    'zipfile.bz2._builtin_open': 'io.open',
    'zipimport._bootstrap': 'importlib._bootstrap',
    'zipimport._bootstrap._bootstrap_external': 'importlib._bootstrap_external',
    'zipimport._bootstrap_external': 'importlib._bootstrap_external',
    'zipimport._bootstrap_external._bootstrap': 'importlib._bootstrap',
    'zipimport._bootstrap_external._code_type': 'types.CodeType',
    'zipimport._code_type': 'types.CodeType',
}
# END generated by scripts/gen_reexport_aliases.py
_MAX_ALIAS_LEN = max(map(len, _REEXPORT_ALIASES), default=0)
_ALIAS_ROOTS = frozenset(k.split(".", 1)[0] for k in _REEXPORT_ALIASES)


def _alias_of(full: str) -> str | None:
    """A renamed stdlib re-export of a DANGEROUS_GLOBALS object that `full` (module.name) walks through
    (`inspect.attrgetter`, `tarfile.bltn_open`): `alias -> real`, else None. No name rule can see these; the
    generated table is identity-derived. Like _reexported_module, the path is re-rooted at every component, raw and
    underscore-stripped (`pprint._types.LambdaType` -> types.LambdaType), so the alias is found however deep a chain
    of module re-exports leads to it (`cgitb.pydoc.inspect.attrgetter`). Only components that start a table key
    are tried, and only up to the longest key: linear in a hostile name."""
    for cand, end in _reroots(full):
        if cand not in _ALIAS_ROOTS:
            continue
        tail = cand + full[end:end + _MAX_ALIAS_LEN + 1]
        k = len(cand)
        while k <= _MAX_ALIAS_LEN:
            k = tail.find(".", k + 1)
            pre = tail if k == -1 else tail[:k]
            if len(pre) > _MAX_ALIAS_LEN:
                break
            real = _REEXPORT_ALIASES.get(pre)
            if real is not None:
                return f"{pre} -> {real}"
            if k == -1:
                break
    return None


# Attribute names that write files, load more code or run a command. A global whose last name component is one
# (`numpy.ndarray.tofile`, `torch.FloatStorage.from_file`, `numpy.load`), or a getattr of one, is MALICIOUS
# whatever the allowlist says.
_EXEC_ATTRS = frozenset({
    "tofile", "dump", "dumps", "save", "savez", "savez_compressed", "savetxt", "from_file", "fromfile",
    "load", "loads", "system", "popen", "exec", "eval", "compile", "open", "write", "writelines",
    "write_bytes", "write_text", "unlink", "remove", "rename", "truncate", "rmtree",
    # process spawn (unambiguous names; run / call are deliberately not here: too common as method names)
    "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "posix_spawn", "posix_spawnp", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput",
    "startfile", "fork", "forkpty"})
_DUNDER_OK = frozenset({("copyreg", "__newobj__"), ("copyreg", "__newobj_ex__")})


def _exec_or_dunder(module: str, name: str) -> bool:
    """Any dotted component of the global in _EXEC_ATTRS, or any component of the NAME a dunder (pickle's
    _getattribute resolves `object.__getattribute__`, `load.__call__` at protocol >= 4). _EXEC_ATTRS is not
    overridable by `extra_allow`: a user allowlist must never unblock file or exec methods."""
    parts = name.split(".")
    for part in parts:
        if part in _EXEC_ATTRS:
            return True
    if any(part in _EXEC_ATTRS for part in module.split(".")):
        return True
    mapped = _compat_pickle.NAME_MAPPING.get((module, name)) or (_compat_pickle.IMPORT_MAPPING.get(module, module), name)
    return mapped not in _DUNDER_OK and (module, name) not in _DUNDER_OK and any(len(p) > 4 and p.startswith("__") and p.endswith("__") for p in parts)


_GETATTR_REFS = frozenset({"builtins.getattr", "__builtin__.getattr"})   # see _GetAttr

# Globals that load a nested pickle from their argument. pickle.loads is already
# DANGEROUS; torch.storage._load_from_bytes is legitimate in old checkpoints, so
# its literal bytes operand is scanned recursively instead.
NESTED_LOADERS = frozenset({"pickle.loads", "_pickle.loads", "torch.storage._load_from_bytes"})
_MAX_NESTED_DEPTH = 3
_MAX_NESTED_BYTES = 64 * 1024 * 1024   # total nested pickle bytes scanned per top-level scan

# Container limits. Files are read whole into memory, so these also bound memory.
MAX_FILE_BYTES = 256 * 1024 * 1024         # larger files are UNCHECKED, never partially read
MAX_ZIP_MEMBER_BYTES = 128 * 1024 * 1024   # per scanned zip member (declared and actual)
MAX_DECOMPRESSED_BYTES = MAX_FILE_BYTES    # output cap for any stdlib decompressor
_MAX_NPY_HEADER = 10_000                   # numpy's own max_header_size (allow_pickle=False)
_NPY_HEADER_HARD = 16 * 1024 * 1024        # np.load(allow_pickle=True) accepts any size; past this: UNCHECKED (limit)
_MAX_COMPRESSION_LAYERS = 2
_TORCH_MAGIC = 0x1950A86A20F9469CFC6C      # first pickle of a legacy (pre-1.6) torch file
_TORCH_LEGACY_STREAMS = 5                  # magic, protocol, sys_info, object, storage keys

# Exact "module.name" (or a whole exact "module") real checkpoints use.
ALLOWED_GLOBALS = frozenset({
    "collections.OrderedDict", "collections.defaultdict", "collections.deque",
    "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_parameter", "torch._utils._rebuild_parameter_with_state",
    "torch.FloatStorage", "torch.DoubleStorage", "torch.HalfStorage", "torch.BFloat16Storage",
    "torch.LongStorage", "torch.IntStorage", "torch.ShortStorage", "torch.CharStorage",
    "torch.ByteStorage", "torch.BoolStorage",
    "torch.Size", "torch.device",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar",
    "numpy.core.numeric._frombuffer", "numpy._core.numeric._frombuffer",
    "numpy.ndarray", "numpy.dtype",
    "_codecs.encode", "copyreg._reconstructor",
    "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.complex",
    "joblib.numpy_pickle.NumpyArrayWrapper",
    "builtins.bytearray", "builtins.object", "builtins.dict", "builtins.list",
    "builtins.tuple", "builtins.int", "builtins.float", "builtins.str", "builtins.bool",
})


_MAX_LISTED = 64   # reasons / globals_seen kept per result; past it one "+N more" entry counts the rest


def _note(lst: list, item: str) -> None:
    """Append `item` to a reasons/globals list: duplicates dropped, at most _MAX_LISTED entries, then a
    single trailing "+N more" entry. A verdict never depends on the text, only on raise_to."""
    n = len(lst)
    if n < _MAX_LISTED:
        if item not in lst:
            lst.append(item)
    elif n == _MAX_LISTED:
        if item not in lst:
            lst.append("+1 more")
    else:   # full: count without the O(n) membership test (the count may include repeats)
        last = lst[-1]
        if last.startswith("+") and last.endswith(" more"):
            lst[-1] = f"+{int(last[1:-5]) + 1} more"


@dataclass
class ArtifactResult:
    path: str
    kind: str
    verdict: str = CLEAN
    reasons: list[str] = field(default_factory=list)
    sha256: str | None = None
    globals_seen: list[str] = field(default_factory=list)
    error: str | None = None

    def raise_to(self, verdict: str, reason: str, pin: bool = False, cls: str | None = None,
                 limit: bool = False, floor: bool = False, unjudged: bool = False) -> None:
        """Raise the verdict (never lowers it) and record why. Past _MAX_LISTED reasons the text is
        counted in "+N more" unless it raises the verdict or is `pin`ned (cap/deadline status).
        cls: the finding's class where it is raised ("exec": a dangerous / file- or exec-capable global, dunder,
        getattr resolution or nested loader; "unresolved": a STACK_GLOBAL whose operands are not static). Classed
        findings are kept in `hits` (not serialised) so the plain-pickle reading can keep exactly those.
        limit: the finding is "not verified because a cap was reached" (never the deadline); kept in `limits`.
        Every UNCHECKED finding is kept in `unchecked` (not serialised; armor's block mode refuses on it) unless
        `floor`: the deadline floor, or a re-raise whose source list is copied separately (_absorb).
        unjudged: the finding means part of the artifact was never judged although the loader may still read it (a
        container zipfile rejects, a stream that does not decompress); kept in `unjudged` (not serialised; armor's
        block mode refuses on it). The verdict is whatever `verdict` says: the flag never changes it."""
        if cls is not None and getattr(self, "armed", True):
            self.__dict__.setdefault("hits", []).append((verdict, cls, reason))
        if verdict == MALICIOUS:   # every MALICIOUS finding, classed or not (uncapped; not serialised): armor reads it
            self.__dict__.setdefault("malicious", []).append(reason)
        if limit:   # a size / decompression / member / opcode cap stopped the scan (uncapped; not serialised): armor
            self.__dict__.setdefault("limits", []).append(reason)   # fails closed on these in block mode
        if verdict == UNCHECKED and not floor:   # something was not judged, for a reason other than the deadline
            self.__dict__.setdefault("unchecked", []).append(reason)
        if unjudged:
            self.__dict__.setdefault("unjudged", []).append(reason)
        rising = _RANK[verdict] > _RANK[self.verdict]
        if rising:
            self.verdict = verdict
        if (rising or pin) and len(self.reasons) >= _MAX_LISTED and reason not in self.reasons:
            self.reasons.insert(_MAX_LISTED - 1, reason)   # what set the verdict / cut the scan is named
            return
        _note(self.reasons, reason)

    def to_dict(self) -> dict:
        return asdict(self)


# --- stack/memo simulation ---------------------------------------------------------
# The stack holds str (a resolvable string) or _X (anything else); _MARK for markers.
_X = object()
_MARK = object()
_N = object()   # plain-pickle reading only: a value the loader cannot have as a str (int, None, a container...)
_R = object()   # plain-pickle reading only: what calling / extending a resolved object returned (could be anything)


def _is_literal(x) -> bool:
    """A value the stream wrote itself (no call produced it): its attributes are its builtin type's."""
    return x is None or type(x) in (str, bytes, int, float, bool) or isinstance(x, (_Tup, _Dict))


def _never_str(x) -> bool:
    """The loader provably does not hold a str here (STACK_GLOBAL on it raises). _Wrap is a NumpyArrayWrapper
    instance (NEWOBJ of that fixed class) and _DType a numpy.dtype(...) result: neither is ever a str, and the
    stream's own wrapper sits on the stack right at the array start, where random array bytes meet it."""
    return (x is None or x is _N or x is _MARK or type(x) in (int, float, bool, bytes)
            or isinstance(x, (_Dict, _Tup, _Wrap, _DType)))


class _Loader:
    """Stack item for a nested-loader global (see NESTED_LOADERS)."""
    __slots__ = ("full",)

    def __init__(self, full: str):
        self.full = full


_CODEC = object()   # stack item for _codecs.encode, resolved when called on literals


_MAIN_MODULES = ("__main__.", "__mp_main__.")


def _main_single(full: str) -> bool:
    """`__main__.X` / `__mp_main__.X` with ONE name component: the only shape that can be the script's own class.
    A dotted `__main__.np.ctypeslib.load_library` walks into whatever the script imported."""
    return full.startswith(_MAIN_MODULES) and "." not in full.split(".", 1)[1]


class _Inst:
    """Stack item: what a constructor of a __main__ / __mp_main__ class built (REDUCE / NEWOBJ / NEWOBJ_EX of the
    class, or copyreg._reconstructor(<class>, ...)). Provenance for getattr(<instance>, 'name'): a bound method of
    the script's own class, which is how multiprocessing carries `pool.map(obj.method)`."""
    __slots__ = ("cls",)

    def __init__(self, cls: str):
        self.cls = cls


class _Glob:
    """Stack item for an ordinary (non-dangerous, non-special) global: provenance for getattr's first arg."""
    __slots__ = ("full",)

    def __init__(self, full: str):
        self.full = full


class _GetAttr(_Loader):
    """Stack item for one reference to builtins.getattr. The reference alone is dangerous (getattr chains
    reach anything); the single shape a pickled class attribute needs, getattr(<global>, 'plain_name'),
    is modelled in _call. A reference never consumed by that call is MALICIOUS when the stream ends."""
    __slots__ = ()


_ATTR_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*")

# Exact (resolved class, attribute) getattr pairs that are a stdlib pickle reconstructor, not an exec getattr:
# ZoneInfo.__reduce__ is (ZoneInfo._unpickle, (key, from_cache)), so every tz-aware datetime / pandas Timestamp
# pickles getattr(zoneinfo.ZoneInfo, '_unpickle'). Accepted ONLY when the getattr result is called at once by REDUCE
# with (literal tz key, int); any other use of it (memo GET, DUP, container, BUILD, other call route, left on the
# stack) stays MALICIOUS. See _Recon.
_GETATTR_RECONSTRUCTORS = frozenset({("zoneinfo.ZoneInfo", "_unpickle")})
_TZ_KEY = re.compile(r"[A-Za-z0-9_+\-]+(?:/[A-Za-z0-9_+\-]+)*")
_TZ_KEY_MAX = 255
# Opcodes the pickler writes between the reconstructor and its REDUCE: the (key, int) tuple and memo writes.
_RECON_GAP = frozenset({"MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT", "FRAME", "GET", "BINGET", "LONG_BINGET", "MARK",
                        "TUPLE", "TUPLE2", "REDUCE", "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE",
                        "SHORT_BINUNICODE", "BINUNICODE8", "INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1",
                        "LONG4"})


class _Recon(_Loader):
    """Stack item: the result of a sanctioned getattr in _GETATTR_RECONSTRUCTORS. A _Loader so every unmodelled
    consumer (_pop, _check_items) is MALICIOUS; pending until an immediate REDUCE consumes it (_recon_call)."""
    __slots__ = ("used", "target")

    def __init__(self, full: str, target: str = ""):
        super().__init__(full)
        self.used = False
        self.target = target


class _Budget:
    """One op counter shared by the top-level scan and every nested scan."""
    __slots__ = ("ops", "max_ops", "nested_bytes", "max_decompressed", "decompressed", "max_member")

    def __init__(self, max_ops: int, max_decompressed: int | None = None, max_member: int | None = None):
        self.max_decompressed = MAX_DECOMPRESSED_BYTES if max_decompressed is None else max_decompressed
        self.max_member = MAX_ZIP_MEMBER_BYTES if max_member is None else max_member
        self.decompressed = 0   # ONE counter for every inflate in this scan (gzip -> zip -> member -> nested)
        self.ops = 0
        self.max_ops = max_ops
        self.nested_bytes = 0


class _Tup:
    __slots__ = ("items",)

    def __init__(self, items: list):
        self.items = items


class _Dict:
    """A dict literal built on the stack; only the first _DICT_KEEP entries are kept. Keys _state_key flags are
    kept apart, uncapped by _DICT_KEEP (`special`), and a key the walk cannot read sets `unknown`."""
    __slots__ = ("d", "overflow", "special", "unknown")

    def __init__(self):
        self.d: dict = {}
        self.overflow = False   # a new key was dropped: the literal is incomplete
        self.special: dict = {}
        self.unknown = False

    def put(self, k, v) -> None:
        if not isinstance(k, str):
            if not isinstance(k, (int, float, bytes, _Tup)) and k is not None:
                self.unknown = True   # a computed key: it may be any string
            return
        if _state_key(k):
            if len(self.special) < _DICT_KEEP or k in self.special:
                self.special[k] = v
            else:
                self.unknown = True
        if k in self.d or len(self.d) < _DICT_KEEP:
            self.d[k] = v   # overwrites of kept keys always apply
        else:
            self.overflow = True


_DICT_KEEP = 64
_WRAPCLS = object()   # stack item for joblib.numpy_pickle.NumpyArrayWrapper
_DTYPE = object()     # stack item for numpy.dtype
_SENTINELS = {"_codecs.encode": _CODEC, "numpy.dtype": _DTYPE,
              "joblib.numpy_pickle.NumpyArrayWrapper": _WRAPCLS}
_SENTINEL_NAMES = {id(v): k for k, v in _SENTINELS.items()}


def _named(x) -> str | None:
    """The global a stack item is (a resolved GLOBAL / STACK_GLOBAL / INST / EXT, possibly through the memo), else None."""
    if isinstance(x, (_Glob, _Loader)):
        return x.full
    return _SENTINEL_NAMES.get(id(x))


def _argname(x) -> str:
    """A call argument as the allowlist records it: the global's name, "None" for a literal None, "#<n>" for a
    literal int, "<str>" / "<bytes>" for a literal str / bytes, "" for anything else (a built object, a value the
    walk cannot know)."""
    n = _named(x)
    if n is not None:
        return n
    if x is None:
        return "None"
    if type(x) is int:
        return f"#{x}"
    if type(x) is str:
        return "<str>"
    if type(x) is bytes or type(x) is _ByteArr:
        return "<bytes>"
    return ""


# BUILD state keys the allowlist judges: setattr of a dunder (slot state: __class__, __dict__), a key the unpickler
# looks up on the object afterwards (__setstate__ for a second BUILD, extend / append / add for APPENDS / ADDITEMS:
# an instance attribute shadows the method), and defaultdict's default_factory (called on a missing key).
_STATE_NAMES = frozenset({"extend", "append", "add", "default_factory"})


def _state_key(k: str) -> bool:
    return k in _STATE_NAMES or (k.startswith("__") and k.endswith("__"))


class _Obj:
    """Stack item: what NEWOBJ / a REDUCE of a named global built (cls: that global, or the class copyreg's
    reconstructor was given). Provenance only, for the allowlist's BUILD rule; otherwise an unknown like _X."""
    __slots__ = ("cls",)

    def __init__(self, cls: str):
        self.cls = cls


class _ByteArr(bytes):
    """What BYTEARRAY8 pushed: the walk reads it as bytes; a distinct object, so a later SETITEM into it is seen."""
    __slots__ = ()


class _Wrap:
    """A NumpyArrayWrapper instance; its state arrives with BUILD."""
    __slots__ = ()


class _NeedMore(EOFError):
    """A walk over a prefix of the file ran off its end: the handle path reads more and walks the stream again."""


class _Unresolved(Exception):
    """The walk cannot continue statically (joblib array layout): UNCHECKED, not a parse error."""


class _CapHit(_Unresolved):
    """A memory cap stopped the walk (memo entries): UNCHECKED and a `limits` finding."""


_MAX_MEMO = 16_000_000   # memo entries per stream (~85 B each in the walker); past it the walk stops (limit)


_DTYPE_RE = re.compile(r"[<>=|]?([biufcSUVMm])(\d+)(?:\[[^\]]*\])?")


class _DType:
    """numpy.dtype(spec, align, copy) plus its BUILD state, enough to size an array."""
    __slots__ = ("spec", "bad", "elsize", "flags", "field_obj")

    def __init__(self, items):
        spec = items[0] if items else None
        self.spec = spec if isinstance(spec, str) else None
        self.bad = self.spec is None
        self.elsize = None
        self.flags = None
        self.field_obj = False

    def apply_state(self, state) -> None:
        it = state.items if isinstance(state, _Tup) else None
        # (version, byteorder, subarray, names, fields, elsize, alignment, flags)
        if not it or len(it) < 8 or it[2] is not None:
            self.bad = True
            return
        self.elsize = it[5] if type(it[5]) is int and it[5] >= 0 else None
        self.flags = it[7] if type(it[7]) is int else None
        if it[3] is not None or it[4] is not None:
            self._structured(it[3], it[4])

    def _structured(self, names, fields) -> None:
        """A structured (record) dtype: spec V<n>, the state's elsize n, names a tuple of str and fields exactly
        those keys, each (dtype, offset[, title]) with a resolved field dtype that fits inside n bytes. It holds
        objects iff a field does (recomputed here, never taken from the state's flags alone)."""
        m = _DTYPE_RE.fullmatch(self.spec or "")
        ok = (m is not None and m.group(1) == "V" and self.elsize == int(m.group(2)) and isinstance(names, _Tup)
              and isinstance(fields, _Dict) and not fields.overflow and names.items
              and all(isinstance(n, str) for n in names.items) and len(set(names.items)) == len(names.items)
              and set(fields.d) == set(names.items))
        obj = False
        if ok:
            for n in names.items:
                v = fields.d[n]
                fi = v.items if isinstance(v, _Tup) else None
                if not fi or len(fi) not in (2, 3) or not isinstance(fi[0], _DType) or type(fi[1]) is not int \
                        or fi[1] < 0:
                    ok = False
                    break
                fo = fi[0].hasobject()
                if fo is None:
                    ok = False
                    break
                if fo:
                    obj = True
                    continue
                fs = fi[0].itemsize()
                if fs is None or fi[1] + fs > self.elsize:
                    ok = False
                    break
        if not ok:
            self.bad = True
            return
        self.field_obj = obj

    def hasobject(self):
        if self.bad:
            return None
        if self.spec.lstrip("<>=|").startswith("O") or (self.flags is not None and self.flags & 1) or self.field_obj:
            return True
        return False if _DTYPE_RE.fullmatch(self.spec) else None

    def itemsize(self):
        m = None if self.bad else _DTYPE_RE.fullmatch(self.spec)
        if not m:
            return None
        n = int(m.group(2))
        size = n * 4 if m.group(1) == "U" else n
        if self.elsize is not None and self.elsize != size:
            return None
        return size

_STR_PUSH = frozenset({"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE",
                       "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"})
_PUT = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_GET = frozenset({"GET", "BINGET", "LONG_BINGET"})
_GLOBAL_ARG = frozenset({"GLOBAL", "INST"})
_MAYBE_STR_PUSH = frozenset({"PERSID", "BINPERSID"})   # persistent_load may return anything
_EXT = frozenset({"EXT1", "EXT2", "EXT4"})
_INT_PUSH = frozenset({"INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4"})


def _effects() -> dict:
    """name -> (pop_to_mark, n_pop, n_push) taken from pickletools' own opcode table."""
    table = {}
    for op in pickletools.opcodes:
        to_mark = pickletools.stackslice in op.stack_before
        before = [x for x in op.stack_before if x not in (pickletools.markobject, pickletools.stackslice)]
        table[op.name] = (to_mark, len(before), len(op.stack_after))
    return table


_EFFECTS = _effects()
_MUTATORS = frozenset({"APPEND", "APPENDS", "ADDITEMS"})


_BAD = object()   # a text argument whose framing is fine but whose value the scanner cannot read
_BIGNUM = object()   # a proto-0 number longer than 64 chars: framing fine, value not needed (pushes _X)
_C_SPACE = " \t\n\v\f\r"
_TEXT_ARGS = frozenset({"stringnl", "unicodestringnl", "stringnl_noescape", "stringnl_noescape_pair"})


def _text_line(f) -> bytes:
    line = f.readline()
    if not line.endswith(b"\n"):
        raise ValueError("pickle exhausted inside a text argument")
    return line[:-1]


def _c_text(raw: bytes) -> str:
    """The C unpickler sees a NUL-terminated string: cut at the first NUL."""
    return raw.split(b"\x00", 1)[0].decode("ascii").strip(_C_SPACE)


def _parse_int(text: str, base0: bool = True):
    if not base0:
        return int(text, 10)
    try:
        return int(text, 0)
    except ValueError:
        if re.fullmatch(r"[+-]?0[0-7]+", text):   # strtol base 0: a leading 0 is octal
            return int(text, 8)
        raise


def _text_number(raw: bytes, code: bytes):
    """Proto-0 I/L/F/PUT/GET argument as the C unpickler reads it (pickletools is stricter).
    Returns _BAD when the value cannot be determined; framing is never in question."""
    try:
        text = _c_text(raw)
        if len(text) > 64:
            # Never convert a hostile digit string (int()/float() are super-linear and this runs per
            # opcode): a value this long is no memo index and no array shape the walk needs. A memo index
            # padded with leading zeros is still read exactly (the loader's int() takes it).
            if code in (b"p", b"g"):
                core = text.lstrip("0")
                return int(core or "0") if len(core) <= 64 and (core or "0").isdigit() and core.isascii() else _BAD
            return _BIGNUM
        if code == b"F":
            return float(text)
        if code in (b"p", b"g"):
            return _parse_int(text, base0=False)
        if code == b"I":
            if text == "00":
                return False
            if text == "01":
                return True
        elif text.endswith("L"):
            text = text[:-1]
        return _parse_int(text)
    except (ValueError, OverflowError, UnicodeDecodeError):
        return _BAD


# pickletools' proto-0 escape decoding (codecs.escape_decode) emits a DeprecationWarning ("invalid escape
# sequence"); the guard's stderr must stay clean. ONE narrow filter installed at import, not a
# per-walk catch_warnings context: that mutates process-global state and is not thread-safe
# (concurrent enter/exit restores stale filters), and this scanner runs in REST/MCP thread pools.
warnings.filterwarnings("ignore", message="invalid escape sequence", category=Warning, module=r"pickletools\Z")


def _genops(f):
    """pickletools.genops, but argument framing is decided here for proto-0 text arguments:
    a line that is \\n-terminated is always consumed, and a value that does not parse is
    reported as _BAD instead of raising. Unknown opcodes and short data still raise."""
    while True:
        pos = f.tell()
        code = f.read(1)
        opcode = pickletools.code2op.get(code.decode("latin-1"))
        if opcode is None:
            if code == b"":
                raise ValueError("pickle exhausted before seeing STOP")
            raise ValueError("at position %s, opcode %r unknown" % (pos, code))
        if opcode.arg is None:
            arg = None
        elif code in (b"I", b"L", b"F", b"p", b"g"):
            arg = _text_number(_text_line(f), code)
        elif opcode.arg.name in _TEXT_ARGS:
            start = f.tell()
            try:
                arg = opcode.arg.reader(f)   # may warn (invalid escape): callers wrap _quiet()
            except ValueError:
                f.seek(start)
                for _ in range(2 if opcode.arg.name == "stringnl_noescape_pair" else 1):
                    _text_line(f)
                arg = _BAD
        else:
            arg = opcode.arg.reader(f)
        yield opcode, arg, pos
        if code == b".":
            return


def _is_dangerous(module: str, name: str) -> str | None:
    """Return the matching DANGEROUS_GLOBALS entry, if any.

    Also checks the Python-2 names pickle itself remaps (__builtin__, cPickle, ...),
    for every protocol: fail toward danger.
    """
    hit = _is_dangerous_exact(module, name)
    if hit:
        return hit
    mapped = _compat_pickle.NAME_MAPPING.get((module, name))
    if mapped:
        module, name = mapped
    else:
        module = _compat_pickle.IMPORT_MAPPING.get(module, module)
    return _is_dangerous_exact(module, name)


def _is_dangerous_exact(module: str, name: str) -> str | None:
    hit = _dotted_prefix_in(module, 0)
    if hit is None and len(module) < _MAX_DANGEROUS_LEN:
        hit = _dotted_prefix_in(module + "." + name, len(module) + 1)
    return hit


def _dotted_prefix_in(s: str, start: int) -> str | None:
    """The first s[:k] (k at a '.' from `start` on, or k = len(s)) in DANGEROUS_GLOBALS. Only prefixes
    up to the longest entry can match: never build O(n^2) prefixes of a hostile dotted name."""
    k = s.find(".", start)
    while k != -1 and k <= _MAX_DANGEROUS_LEN:
        if s[:k] in DANGEROUS_GLOBALS:
            return s[:k]
        k = s.find(".", k + 1)
    return s if len(s) <= _MAX_DANGEROUS_LEN and s in DANGEROUS_GLOBALS else None


def _is_allowed(module: str, name: str, extra: frozenset) -> bool:
    full = f"{module}.{name}"
    return (full in ALLOWED_GLOBALS or module in ALLOWED_GLOBALS
            or full in extra or module in extra)


class _Walker:
    def __init__(self, result: ArtifactResult, budget: _Budget, extra_allow: frozenset, depth: int = 0):
        self.depth = depth
        self.r = result
        self.b = budget
        self.extra = extra_allow
        self.stack: list = []
        self.memo: list | dict = []
        self.seen: set[str] = set()
        # Every global and how it is used, for a runtime caller's allowlist (armor block mode): ("ref", name, module)
        # each resolved global with the module the loader imports for it (the rest is the attribute walk);
        # ("call", name, arg0, arg1) REDUCE / INST / OBJ of it (argN as _argname records it, "-" when there is no
        # such argument; both None when the arguments are not static); ("new", name, arg0, arg1) NEWOBJ /
        # NEWOBJ_EX; ("attr", G, "name") getattr(G, 'name'); ("recon", name) a sanctioned getattr reconstructor
        # (_GETATTR_RECONSTRUCTORS) called in its one accepted shape; ("opaque", op) a call whose callable is not a
        # named global; ("mut", name, op) BUILD / SETITEM(S) / APPEND(S) / ADDITEMS applied to a global itself;
        # ("state", where, key, value) a BUILD state key the unpickler or a later call acts on (see _STATE_KEYS;
        # where "dict" / "slot", key "?" for a key the walk cannot read, ("state", "opaque", "", "", cls) a BUILD
        # whose state is not a dict / (dict, slots) literal; the last item: the class the target was built from,
        # "" when unknown); ("rebuild", cls) a second BUILD on an object a BUILD already filled (honest picklers
        # write one BUILD per object; a second rewrites it in place, e.g. an index array a sparse container already
        # holds); ("tbuild", cls) a BUILD on what a torch._utils._rebuild_* call returned (Tensor.__setstate__:
        # set_ / .data, never written by torch); ("xmemo",) a memo GET of a key never PUT in this stream (every PUT
        # read exactly: only an Unpickler reused across loads has it); ("smut", cls) SETITEM(S) into a bytearray or
        # into a numpy reconstructor / torch rebuild result (_buffer_mut). Uncapped, not serialised, never read for a
        # verdict.
        self.uses: dict = result.__dict__.setdefault("uses", {})   # insertion-ordered: the first use comes first
        self.built: dict = {}   # id -> object of every walk object a BUILD filled (kept alive: ids stay unique)
        self.noref = False   # a GLOBAL / INST whose text argument the scanner could not read (no loader resolves it)
        self.bad_flagged = False
        self.pending: set = set()   # _GetAttr references not yet consumed by a sanctioned call
        self.recon_live = None   # the _Recon awaiting its immediate REDUCE: only _RECON_GAP opcodes may run first
        self.data = b""   # the buffer being walked; joblib array skipping needs its length
        self.partial = False   # data is a prefix of the file (handle path): running off its end means "read more"
        self.plain = False   # the pickle.load reading: a NumpyArrayWrapper BUILD is an ordinary BUILD (no skip)

    # global resolution + verdicting
    def _global(self, module: str, name: str):
        """Check one resolved global. Returns a _Loader for nested loaders, else _X."""
        # The import system reads names as C strings: __import__('os\x00zz') is os.
        module = module.split("\x00", 1)[0]
        name = name.split("\x00", 1)[0]
        full = f"{module}.{name}"
        if not self.noref:
            self.uses.setdefault(("ref", full, module))
        if full in _GETATTR_REFS:
            g = _GetAttr("builtins.getattr")
            self.pending.add(g)
            if "builtins.getattr" not in self.seen:
                self.seen.add("builtins.getattr")
                _note(self.r.globals_seen, full)
            return g
        loader = _Loader(full) if full in NESTED_LOADERS else _SENTINELS.get(full, _Glob(full))
        if full in self.seen:
            return loader
        self.seen.add(full)
        _note(self.r.globals_seen, full)   # capped at _MAX_LISTED, then "+N more"
        if full.startswith(_MAIN_MODULES):   # uncapped: a runtime caller (armor) resolves each against the live module
            self.r.__dict__.setdefault("main_globals", []).append(full)
        if _name_too_long(full):
            self.r.raise_to(MALICIOUS, f"global name too long to judge ({len(full)} chars, "
                                       f"{full.count('.') + 1} components): {full[:80]}...", cls="exec")
            return loader
        hit = _is_dangerous(module, name)
        rex = None if hit else _reexported_module(name)
        ali = None if hit or rex else _alias_of(full)
        if hit:
            verdict, reason = MALICIOUS, f"dangerous global {full} (matches {hit})"
        elif rex:
            verdict, reason = MALICIOUS, f"reaches dangerous {rex} via {full}"
        elif ali:
            verdict, reason = MALICIOUS, f"global {full}: {ali.replace(' -> ', ' is an alias of ', 1)}"
        elif _exec_or_dunder(module, name):
            verdict, reason = MALICIOUS, f"global {full} names a file/exec-capable or dunder attribute"
        elif not _is_allowed(module, name, self.extra):
            verdict, reason = SUSPICIOUS, f"global {full} is not on the allowlist"
        else:
            return loader
        r = self.r
        if verdict != MALICIOUS and len(r.reasons) > _MAX_LISTED and _RANK[verdict] <= _RANK[r.verdict]:
            _note(r.reasons, "")   # past the listing cap: only counted (no per-global text work)
        else:   # the reason that raises the verdict is always kept; every exec-class finding is classed
            r.raise_to(verdict, reason, cls="exec" if verdict == MALICIOUS else None)
        return loader

    def _made(self, func, items, out):
        """Provenance for BUILD: what a NEWOBJ / REDUCE of a named global built (the class for copyreg's
        reconstructors). Only replaces the walk's own unknown (_X) outside the plain reading."""
        if out is not _X or self.plain:
            return out
        name = _named(func)
        if name in ("copyreg._reconstructor", "copyreg.__newobj__", "copyreg.__newobj_ex__"):
            name = _named(items[0]) if items else None
        return _Obj(name) if name else out

    def _buffer_mut(self, d) -> None:
        """SETITEM / SETITEMS into a bytearray, an array.array or what a numpy reconstructor / _frombuffer / torch
        rebuild built: an in-place rewrite of a buffer something may already have validated (pyarrow offsets, sparse
        indices). Honest picklers write a buffer's content once."""
        if type(d) is _ByteArr:
            self.uses.setdefault(("smut", "builtins.bytearray"))
        elif isinstance(d, _Obj) and d.cls and (
                d.cls in ("builtins.bytearray", "__builtin__.bytearray", "array.array", "array._array_reconstructor")
                or d.cls.startswith("torch._utils._rebuild_")
                or (d.cls.startswith("numpy.") and d.cls.endswith(("._reconstruct", "._frombuffer")))):
            self.uses.setdefault(("smut", d.cls))

    def _state_use(self, state, target=None) -> None:
        """Record the BUILD state keys the allowlist judges (see self.uses)."""
        cls = target.cls if isinstance(target, _Obj) else ""
        lit = (int, float, str, bytes, bool, _Tup)
        if isinstance(state, _Dict):
            parts = (("dict", state),)
        elif isinstance(state, _Tup) and len(state.items) == 2:   # (dict state, slot state) when no __setstate__
            parts = (("dict", state.items[0]), ("slot", state.items[1]))
        elif isinstance(state, lit) or state is None:
            return   # a __setstate__ argument (ndarray's tuple, a scalar): never setattr'd key by key
        else:
            parts = (("dict", state),)
        for where, d in parts:
            if d is None or isinstance(d, lit):
                continue
            if not isinstance(d, _Dict):
                self.uses.setdefault(("state", "opaque", "", "", cls))
                continue
            if d.unknown:
                self.uses.setdefault(("state", where, "?", "", cls))
            for k, v in d.special.items():
                self.uses.setdefault(("state", where, k, _argname(v), cls))

    def _use(self, kind: str, op: str, func, items) -> None:
        """Record a call route for the allowlist (see self.uses)."""
        name = _named(func)
        if name is None:
            self.uses.setdefault(("opaque", op))
            return
        if isinstance(func, _GetAttr):
            return   # its ("attr", ...) record is made where the call is modelled
        if items is None:
            a0 = a1 = None
        else:
            a0, a1 = (_argname(items[i]) if len(items) > i else "-" for i in (0, 1))
        self.uses.setdefault((kind, name, a0, a1))

    def _call(self, func, items):
        out = self._call0(func, items)
        if self.plain and out is _X and func is not _X and not _never_str(func) and not isinstance(func, str):
            return _R   # a resolved callable's result: STACK_GLOBAL over it is deliberate construction
        return out

    def _call0(self, func, items):
        """A call route (REDUCE/INST/OBJ/NEWOBJ*). items: list of literal operands, or None
        when the argument tuple was not built statically. Returns the value to push."""
        if func is _WRAPCLS:
            return _Wrap()
        if func is _DTYPE:
            return _DType(items or [])
        if func is _CODEC:
            if (items and len(items) == 2 and isinstance(items[0], str) and isinstance(items[1], str)
                    and items[1].lower() in ("latin1", "latin-1")):
                try:
                    return items[0].encode("latin-1")
                except UnicodeEncodeError:
                    return _X
            return _X
        if isinstance(func, _Glob):
            if _main_single(func.full):
                return _Inst(func.full)
            if (func.full == "copyreg._reconstructor" and items and isinstance(items[0], _Glob)
                    and _main_single(items[0].full)):
                return _Inst(items[0].full)
        if isinstance(func, _Recon):   # only REDUCE may call it (_recon_call); OBJ / NEWOBJ / NEWOBJ_EX may not
            self.pending.discard(func)
            self.r.raise_to(MALICIOUS, f"{func.full} called other than by an immediate REDUCE", cls="exec")
            return _X
        if isinstance(func, _GetAttr):
            if (items is not None and len(items) == 2 and isinstance(items[0], _Glob) and type(items[1]) is str
                    and (items[0].full, items[1]) in _GETATTR_RECONSTRUCTORS):
                self.pending.discard(func)
                rec = _Recon(f"getattr({items[0].full}, {items[1]!r})", f"{items[0].full}.{items[1]}")
                self.pending.add(rec)   # MALICIOUS at stream end unless _recon_call consumes it
                if self.recon_live is not None:
                    self.r.raise_to(MALICIOUS, f"{self.recon_live.full} not called before another", cls="exec")
                self.recon_live = rec
                return rec
            if (items is not None and len(items) == 2 and isinstance(items[1], str)
                    and _name_too_long(f"{items[0].full}.{items[1]}" if isinstance(items[0], _Glob) else items[1])):
                self.pending.discard(func)
                self.r.raise_to(MALICIOUS, f"getattr attribute name too long to judge ({len(items[1])} chars)",
                                cls="exec")
                return _X
            rex = (_reexported_module(items[1]) if items is not None and len(items) == 2 and isinstance(items[1], str)
                   else None)
            if rex is None and items is not None and len(items) == 2 and isinstance(items[1], str) \
                    and isinstance(items[0], _Glob):
                ali = _alias_of(f"{items[0].full}.{items[1]}")
                rex = ali and ali.replace(" -> ", " (alias of ", 1) + ")"
            if rex:   # getattr(<anything>, '_os' / 'builtins' ...) or getattr(inspect, 'attrgetter'): a re-export
                self.pending.discard(func)
                target = items[0].full if isinstance(items[0], _Glob) else "<object>"
                self.r.raise_to(MALICIOUS, f"getattr({target}, {items[1]!r}): reaches dangerous {rex}", cls="exec")
                return _X
            ok = (items is not None and len(items) == 2 and isinstance(items[0], _Glob)
                  and isinstance(items[1], str) and _ATTR_NAME.fullmatch(items[1])
                  and not _is_dangerous(items[0].full, items[1]))
            if ok:
                self.pending.discard(func)
                self.uses.setdefault(("attr", items[0].full, items[1]))
                if items[1] in _EXEC_ATTRS:
                    self.r.raise_to(MALICIOUS, f"getattr({items[0].full}, {items[1]!r}): file/exec-capable attribute", cls="exec")
                else:   # never CLEAN: an allowlisted class's methods (from_file, fromkeys, mro) are not judged here
                    self.r.raise_to(SUSPICIOUS, f"getattr({items[0].full}, {items[1]!r}): attribute not judged statically")
            elif (items is not None and len(items) == 2 and isinstance(items[1], str) and _ATTR_NAME.fullmatch(items[1])
                  and (isinstance(items[0], _Inst) or _is_literal(items[0]))):
                # getattr(<provenance-known object>, 'plain_name'): how pickle / ForkingPickler carry a bound method
                # of the script's own class, or of a literal ("abc".upper). Same verdict as any other getattr use;
                # its own reason so an IPC caller can tell it apart. Any other object (a module reached through a
                # helper, an attribute result, an unknown call's result) stays the generic misuse below.
                self.pending.discard(func)
                what = f"<{items[0].cls} instance>" if isinstance(items[0], _Inst) else "<literal>"
                self.r.raise_to(MALICIOUS, f"getattr({what}, {items[1]!r}): bound method / attribute of a "
                                           f"provenance-known object", cls="exec")
            else:
                self.r.raise_to(MALICIOUS, "builtins.getattr called other than getattr(<global>, 'plain_name')", cls="exec")
            return _X
        if not isinstance(func, _Loader):
            return _X
        blobs = [x for x in items if isinstance(x, bytes)] if items is not None else []
        if items is None or len(items) != 1 or len(blobs) != 1:
            self.r.raise_to(MALICIOUS, f"{func.full} called with a non-literal argument", cls="exec")
        elif self.depth >= _MAX_NESTED_DEPTH:
            self.r.raise_to(MALICIOUS, f"{func.full} nested deeper than {_MAX_NESTED_DEPTH} levels", cls="exec")
        elif self.b.nested_bytes + len(blobs[0]) > _MAX_NESTED_BYTES:
            self.r.raise_to(SUSPICIOUS, f"{func.full}: nested byte budget exhausted; opcodes unscanned",
                            limit=True)
        else:
            self.b.nested_bytes += len(blobs[0])
            if blobs[0][:4] == b"PK\x03\x04":   # torch >= 1.6 zip container
                inner = _scan_zip(blobs[0], "<nested>", self.b, self.extra, self.depth + 1,
                                  _MAX_NESTED_BYTES - self.b.nested_bytes)
            else:
                inner = _scan(blobs[0], "<nested>", self.b, self.extra, self.depth + 1, tail_ok=True)
            verdict = inner.verdict if _RANK[inner.verdict] > _RANK[SUSPICIOUS] else SUSPICIOUS
            inner_exec = any(c == "exec" for _v, c, _r in getattr(inner, "hits", ()))
            _carry(self.r, inner, "(nested)")
            self.r.raise_to(verdict, f"{func.full} loads a nested pickle: "
                            + ("; ".join(inner.reasons[:5]) or "inner stream clean"),
                            cls="exec" if inner_exec else None)
            for g in inner.globals_seen:
                _note(self.r.globals_seen, f"(nested) {g}")
        return _X

    def _recon_call(self, func: "_Recon", args):
        """REDUCE of a _Recon straight off the stack: exactly (literal tz key, int). Anything else is MALICIOUS."""
        self.pending.discard(func)
        if self.recon_live is not func:
            self.r.raise_to(MALICIOUS, f"{func.full} not called at once", cls="exec")
        self.recon_live = None
        it = args.items if isinstance(args, _Tup) else None
        if func.used:
            self.r.raise_to(MALICIOUS, f"{func.full} called more than once", cls="exec")
        elif (it is None or len(it) != 2 or type(it[0]) is not str or type(it[1]) is not int
              or len(it[0]) > _TZ_KEY_MAX or not _TZ_KEY.fullmatch(it[0])):
            self.r.raise_to(MALICIOUS, f"{func.full} called other than with (literal tz key, int)", cls="exec")
        else:
            self.uses.setdefault(("recon", func.target))
        func.used = True
        return _R if self.plain else _X

    def _slice(self) -> list:
        """Pop items down to (and including) the nearest MARK, oldest first."""
        items = []
        while self.stack:
            x = self.stack.pop()
            if x is _MARK:
                break
            items.append(x)
        items.reverse()
        return items

    def _pop_raw(self):
        return self.stack.pop() if self.stack else _X

    def _pop(self):
        """Pop for ops that are not calls: a nested loader consumed here is unmodelled."""
        x = self._pop_raw()
        if isinstance(x, _Loader):
            self.r.raise_to(MALICIOUS, f"{x.full} consumed by an unmodelled opcode", cls="exec")
            return _X
        if x is _WRAPCLS:
            self._wrapcls_misuse()
            return _X
        return x

    def _bad_arg(self, name: str, pos: int = -1) -> None:
        if name in _GLOBAL_ARG:
            cls = "exec"
            if self.plain and pos >= 0:
                # the pickle.load reading of array bytes: the loader decodes both lines (GLOBAL UTF-8, INST ASCII)
                # and fails on anything else, so only a pair it could actually import is an exec-class finding
                lines = self.data[pos + 1:].split(b"\n", 2)
                try:
                    if len(lines) < 3:
                        raise UnicodeDecodeError("utf-8", b"", 0, 1, "short")
                    enc = "ascii" if name == "INST" else "utf-8"   # load_inst decodes ASCII, load_global UTF-8
                    lines[0].decode(enc), lines[1].decode(enc)
                except UnicodeDecodeError:
                    cls = "parse"
            self.r.raise_to(MALICIOUS, f"{name} argument is not readable by the scanner but may be by the loader", cls=cls)
        elif not self.bad_flagged:
            self.bad_flagged = True
            self.r.raise_to(UNCHECKED, "proto-0 text argument not parseable by scanner; value unknown")

    def _wrapcls_misuse(self) -> None:
        # joblib only ever writes the wrapper as the class of a NEWOBJ (or called directly).
        # Any other use (copyreg._reconstructor, a list item, ...) builds a wrapper this walk
        # cannot see, so the inline array bytes would desync it.
        self.r.raise_to(MALICIOUS, "NumpyArrayWrapper used other than as a constructor call", cls="exec")

    def _stream(self, stream: io.BytesIO) -> bool:
        """Walk one pickle stream from the current position. Returns False if the cap was hit."""
        self.pending.clear()
        try:
            return self._stream_run(stream)
        finally:
            if self.pending:
                self.pending.clear()
                self.r.raise_to(MALICIOUS, "dangerous global builtins.getattr not used as getattr(<global>, 'plain_name')"
                                           " (or a sanctioned reconstructor getattr not called at once)", cls="exec")

    def _stream_run(self, stream: io.BytesIO) -> bool:
        self.stack.clear()
        # The memo is a list while its keys are exactly 0..n-1 (every MEMOIZE stream, and PUT streams written in
        # order): 8 bytes an entry, like the loader's own memo array. The first out-of-order key turns it into a
        # dict, bounded at _MAX_MEMO entries. The list is bounded by the stream: past half the bytes walked there
        # are more entries than any loadable stream can make (each needs a push before it).
        self.memo = memo = []
        self.memo_unsure = False   # a PUT whose index was not read exactly: a "missing" key may be there
        self.recon_live = None
        stack, uses = self.stack, self.uses
        list_cap = max(_MAX_MEMO, len(self.data) // 2)
        for opcode, arg, _pos in _genops(stream):
            if self.b.ops >= self.b.max_ops:
                self.cap_pos = _pos   # this opcode was read but not judged
                return False
            self.b.ops += 1
            if not self.b.ops & 1023:
                _dl_check("pickle opcodes")
            name = opcode.name
            bad = arg is _BAD
            if bad:
                self._bad_arg(name, _pos)
                arg = None
            if self.recon_live is not None and name not in _RECON_GAP:
                self.r.raise_to(MALICIOUS, f"{self.recon_live.full} not called at once ({name} in between)",
                                cls="exec")
                self.recon_live = None
            if name in _STR_PUSH:
                stack.append(arg if isinstance(arg, str) else _X)
            elif name == "MEMOIZE":
                if type(memo) is list:
                    if len(memo) >= list_cap:
                        raise _CapHit(f"pickle memo exceeds {list_cap} entries")
                    memo.append(stack[-1] if stack else _X)
                else:
                    if len(memo) >= _MAX_MEMO:
                        raise _CapHit(f"pickle memo exceeds {_MAX_MEMO} entries")
                    memo[len(memo)] = stack[-1] if stack else _X
            elif name in _PUT:
                if bad or type(arg) is not int:
                    self.memo_unsure = True
                    if stack and isinstance(stack[-1], _Recon):   # stored where a later GET cannot be matched
                        self.r.raise_to(MALICIOUS, f"{stack[-1].full} stored under an unreadable memo index",
                                        cls="exec")
                if type(memo) is list:
                    if isinstance(arg, int) and 0 <= arg <= len(memo):   # bool: "01" reads as True, the loader's 1
                        if arg == len(memo):
                            if len(memo) >= list_cap:
                                raise _CapHit(f"pickle memo exceeds {list_cap} entries")
                            memo.append(stack[-1] if stack else _X)
                        else:
                            memo[arg] = stack[-1] if stack else _X
                        continue
                    if len(memo) >= _MAX_MEMO:
                        raise _CapHit(f"pickle memo exceeds {_MAX_MEMO} entries")
                    self.memo = memo = dict(enumerate(memo))
                if len(memo) >= _MAX_MEMO and arg not in memo:
                    raise _CapHit(f"pickle memo exceeds {_MAX_MEMO} entries")
                memo[arg] = stack[-1] if stack else _X
            elif name in _GET:
                # plain: a key genuinely absent (index read exactly, every PUT exact) fails the loader
                gone = self.plain and not bad and type(arg) is int and not self.memo_unsure
                if type(memo) is list:
                    got = (memo[arg] if isinstance(arg, int) and 0 <= arg < len(memo) else (_N if gone else _X))
                else:
                    got = memo.get(arg, _N if gone else _X)
                if (got is _X or got is _N) and not bad and type(arg) is int and not self.memo_unsure and (
                        not isinstance(memo, list) or not 0 <= arg < len(memo)) and (
                        isinstance(memo, list) or arg not in memo):
                    uses.setdefault(("xmemo",))   # a key never PUT in this stream: only a reused Unpickler has it
                if isinstance(got, _Recon):   # a reconstructor reached a second time: not the pickler's shape
                    self.r.raise_to(MALICIOUS, f"{got.full} reached via memo GET", cls="exec")
                    got = _X
                stack.append(got)
            elif name == "MARK":
                stack.append(_MARK)
            elif name in _INT_PUSH:
                stack.append(arg if type(arg) is int else (_N if self.plain else _X))
            elif name == "NONE":
                stack.append(None)
            elif name == "NEWTRUE":
                stack.append(True)
            elif name == "NEWFALSE":
                stack.append(False)
            elif name == "EMPTY_TUPLE":
                stack.append(_Tup([]))
            elif name == "EMPTY_DICT":
                stack.append(_Dict())
            elif name == "DICT":
                items = self._slice()
                self._check_items(items)
                d = _Dict()
                for i in range(0, len(items) - 1, 2):
                    d.put(items[i], items[i + 1])
                stack.append(d)
            elif name == "SETITEM":
                v, k, d = self._pop(), self._pop(), self._pop_raw()
                if _named(d) is not None:
                    uses.setdefault(("mut", _named(d), name))
                self._buffer_mut(d)
                if isinstance(d, _Dict):
                    d.put(k, v)
                stack.append(d if isinstance(d, _Dict) else _X)
            elif name == "SETITEMS":
                items = self._slice()
                self._check_items(items)
                d = self._pop_raw()
                if _named(d) is not None:
                    uses.setdefault(("mut", _named(d), name))
                self._buffer_mut(d)
                if isinstance(d, _Dict):
                    for i in range(0, len(items) - 1, 2):
                        d.put(items[i], items[i + 1])
                stack.append(d if isinstance(d, _Dict) else _X)
            elif name == "BUILD":
                state, obj = self._pop(), self._pop()
                if isinstance(obj, _Glob):
                    uses.setdefault(("mut", obj.full, name))
                if isinstance(obj, (_Obj, _Inst, _Wrap, _DType)):
                    ocls = getattr(obj, "cls", "") or ""
                    if id(obj) in self.built:
                        uses.setdefault(("rebuild", ocls))
                    else:
                        self.built[id(obj)] = obj
                    if ocls.startswith("torch._utils._rebuild_"):
                        uses.setdefault(("tbuild", ocls))
                self._state_use(state, obj)
                if isinstance(obj, _DType):
                    obj.apply_state(state)
                elif isinstance(obj, _Wrap):
                    if self.plain:
                        self.r.armed = True   # array bytes start here: from now on only classed findings count
                    elif not self._after_wrapper(stream, state):
                        return False
                stack.append(obj if isinstance(obj, (_DType, _Wrap, _Inst, _Obj)) or self.plain else _X)   # plain: BUILD returns obj
            elif name == "DUP":
                top = stack[-1] if stack else _X
                if isinstance(top, _Recon):
                    self.r.raise_to(MALICIOUS, f"{top.full} duplicated (DUP)", cls="exec")
                    top = _X
                stack.append(top)
            elif name == "GLOBAL":
                module, _, nm = str(arg).partition(" ")
                self.noref = bad
                stack.append(self._global(module, nm))
                self.noref = False
            elif name == "INST":
                module, _, nm = str(arg).partition(" ")
                self.noref = bad
                func = self._global(module, nm)
                self.noref = False
                items = self._slice()
                self._check_items(items)
                self._use("call", name, func, items)
                stack.append(self._call(func, items))
            elif name == "OBJ":
                items = self._slice()
                self._check_items(items[1:])
                self._use("call", name, items[0] if items else _X, items[1:])
                stack.append(self._call(items[0], items[1:]) if items else _X)
            elif name == "NEWOBJ":
                args, cls = self._pop_raw(), self._pop_raw()
                self._check_items([args])
                self._use("new", name, cls, args.items if isinstance(args, _Tup) else None)
                stack.append(self._made(cls, None, self._call(cls, args.items if isinstance(args, _Tup) else None)))
            elif name == "NEWOBJ_EX":
                kw = self._pop()   # kwargs
                args, cls = self._pop_raw(), self._pop_raw()
                self._check_items([args])
                self._use("new", name, cls, args.items if isinstance(args, _Tup) and isinstance(kw, _Dict)
                          and not kw.d and not kw.overflow else None)
                stack.append(self._made(cls, None, self._call(cls, args.items if isinstance(args, _Tup) else None)))
            elif name == "STACK_GLOBAL":
                nm, module = self._pop(), self._pop()
                if isinstance(module, str) and isinstance(nm, str):
                    stack.append(self._global(module, nm))
                else:
                    # plain reading: only an operand the loader provably does not hold as a str drops it (the
                    # loader raises); a resolved object (global, attribute, call result) is deliberate: exec
                    if self.plain and (_never_str(module) or _never_str(nm)):
                        cls = None
                    elif self.plain and any(not isinstance(x, str) and x is not _X for x in (module, nm)):
                        cls = "exec"
                    else:
                        cls = "unresolved"
                    self.r.raise_to(MALICIOUS, "STACK_GLOBAL operands cannot be resolved statically"
                                    + (" (an operand is a resolved object)" if cls == "exec" else ""), cls=cls)
                    stack.append(_X)
            elif name in _EXT:
                hit = copyreg._inverted_registry.get(arg)
                if hit:
                    self._global(*hit)
                else:
                    self.r.raise_to(UNCHECKED, f"extension code {arg} is not resolvable here")
                stack.append(_R if self.plain else _X)
            elif name == "BYTEARRAY8":
                stack.append(_ByteArr(arg))
            elif name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
                stack.append(bytes(arg))
            elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
                n = int(name[-1])
                items = stack[-n:] if len(stack) >= n else list(stack)
                del stack[len(stack) - len(items):]
                self._check_items(items)
                stack.append(_Tup(items))
            elif name == "TUPLE":
                items = []
                while stack and stack[-1] is not _MARK:
                    items.append(stack.pop())
                if stack:
                    stack.pop()
                items.reverse()
                self._check_items(items)
                stack.append(_Tup(items))
            elif name == "REDUCE":
                args, func = self._pop_raw(), self._pop_raw()
                self._check_items([args])
                if isinstance(func, _Recon):
                    stack.append(self._recon_call(func, args))
                else:
                    if self.recon_live is not None:   # some other call ran before the reconstructor's own
                        self.r.raise_to(MALICIOUS, f"{self.recon_live.full} not called at once (another REDUCE "
                                                   f"in between)", cls="exec")
                        self.recon_live = None
                    self._use("call", name, func, args.items if isinstance(args, _Tup) else None)
                    stack.append(self._made(func, args.items if isinstance(args, _Tup) else None,
                                            self._call(func, args.items if isinstance(args, _Tup) else None)))
            else:
                to_mark, n_pop, n_push = _EFFECTS[name]
                if to_mark:
                    self._check_items(self._slice())
                if name in _MUTATORS and len(stack) >= n_pop and _named(stack[-n_pop]) is not None:
                    uses.setdefault(("mut", _named(stack[-n_pop]), name))   # list.append / extend / set.add on a global itself
                for _ in range(n_pop):
                    self._pop()
                stack.extend([_N if self.plain and name not in _MAYBE_STR_PUSH else _X] * n_push)
        return True

    def _after_wrapper(self, stream: io.BytesIO, state) -> bool:
        """joblib writes each numpy array's raw bytes (or, for object dtype, a nested pickle)
        inline right after the NumpyArrayWrapper's BUILD. Compute where they end, from the
        statically literal shape and dtype, and move the stream past them. Returns False if
        the opcode cap was hit. Raises _Unresolved if the layout is not statically known."""
        self.r.wrapped = True   # this stream needs the plain-pickle reading too (_plain_walk)
        if self.depth == 0:
            self.r.kind = "joblib"
        if isinstance(state, _Dict) and state.overflow:
            # joblib's writer emits a six-key state; more is an attempt to desync this walk
            self.r.raise_to(MALICIOUS, f"NumpyArrayWrapper state has more than {_DICT_KEEP} keys", cls="exec")
            return True
        d = state.d if isinstance(state, _Dict) else None
        shape, dt = (d.get("shape"), d.get("dtype")) if d is not None else (None, None)
        if (not isinstance(shape, _Tup) or not isinstance(dt, _DType)
                or not all(type(x) is int and x >= 0 for x in shape.items)):
            raise _Unresolved("joblib array layout unresolved (shape/dtype not literal)")
        pos = stream.tell()
        obj = dt.hasobject()
        if obj is None:
            raise _Unresolved("joblib array layout unresolved (dtype not recognised)")
        if obj:
            if self.depth >= _MAX_NESTED_DEPTH:
                self.r.raise_to(MALICIOUS, f"joblib object array nested deeper than {_MAX_NESTED_DEPTH} levels", cls="exec")
                return True
            inner = _Walker(self.r, self.b, self.extra, self.depth + 1)
            inner.data, inner.partial = self.data, self.partial
            return inner._stream(stream)
        size = dt.itemsize()
        if size is None:
            raise _Unresolved("joblib array layout unresolved (dtype size not recognised)")
        count = 1
        for x in shape.items:
            count *= x
        skip = count * size
        if "numpy_array_alignment_bytes" in d and d["numpy_array_alignment_bytes"] is not None:
            if type(d["numpy_array_alignment_bytes"]) is not int:
                raise _Unresolved("joblib array layout unresolved (alignment)")
            if pos >= len(self.data):
                if self.partial:
                    raise _NeedMore()
                raise _Unresolved("joblib array layout unresolved (alignment)")
            skip += 1 + self.data[pos]   # one length byte, then that many 0xff padding bytes
        if pos + skip > len(self.data):
            if self.partial:
                raise _NeedMore()   # the handle path rolls this stream back and walks it again with more bytes
            raise _Unresolved("joblib array data truncated")
        stream.seek(pos + skip)
        return True

    def _check_items(self, items) -> None:
        for x in items:
            if isinstance(x, _Loader):
                self.r.raise_to(MALICIOUS, f"{x.full} consumed by an unmodelled opcode", cls="exec")
            elif x is _WRAPCLS:
                self._wrapcls_misuse()


def scan_pickle_bytes(data: bytes, name: str = "<bytes>", *, max_ops: int = MAX_PICKLE_OPS,
                      extra_allow: frozenset[str] = frozenset(), deadline: float | None = None) -> ArtifactResult:
    with _Scope(deadline) as sc:
        try:
            _dl_check("not started")
            res = _scan(data, name, _Budget(max_ops), extra_allow, 0, tail_ok=False)
        except _DeadlineHit:
            res = ArtifactResult(path=name, kind="pickle")
        sc.floor(res)
        return res


def _plain_walk(data: bytes, start: int, res: ArtifactResult, budget: _Budget, extra: frozenset, depth: int,
                partial: bool, nb0: int, loads: int = 1) -> bool:
    """The pickle.load / torch.load(weights_only=False) reading of one stream that held a NumpyArrayWrapper.
    joblib's reader skips each array's bytes; a plain unpickler reads them as opcodes with the stack and memo the
    stream built so far. So the stream is walked once more from its start by the same walker in plain mode (a wrapper
    BUILD is an ordinary BUILD: no skip, no _Unresolved). Up to the first array start that reading is the main walk
    (already judged); after it only classed findings count: "exec" is MALICIOUS, an unresolvable STACK_GLOBAL is
    SUSPICIOUS, the op cap is SUSPICIOUS; parse errors, truncation and allowlist misses there are array data, not
    findings. The final verdict is the max of both readings. Own op budget; nested loader bytes share `budget`'s
    64 MiB bound. Returns True when `partial` and the reading ran off the end of `data` (the handle path reads more
    and walks the stream again). nb0: the nested-bytes count when this stream started (its nested loaders are
    charged once per reading, against the one bound, not twice). loads: how many pickle.load calls the real loader
    makes in a row (1 for a pickle / joblib / torch-zip data.pkl; 5 for legacy torch, each starting where the PLAIN
    reading's previous STOP left the file, which a skipped array can move into what the joblib reading calls data).
    The reading is armed at the first wrapper BUILD and stays armed for every later load."""
    scratch = ArtifactResult(path=res.path, kind="pickle")
    scratch.armed = False
    pb = _Budget(budget.max_ops, budget.max_decompressed, budget.max_member)
    pb.nested_bytes = nb0
    w = _Walker(scratch, pb, extra, depth)
    w.plain, w.data = True, data
    f = io.BytesIO(data)
    f.seek(start)
    hit = capped = False
    try:
        for _ in range(loads):
            if f.tell() >= len(data):
                if partial:
                    return True   # the next load starts past the bytes read so far
                break   # the loader hits EOF and raises: nothing after runs
            if not w._stream(f):
                capped = True
                break
    except _DeadlineHit as e:
        hit = e
    except _CapHit as e:
        res.raise_to(UNCHECKED, f"pickle.load reading: {e}", limit=True)
        res.__dict__.setdefault("plain", []).append(f"pickle.load reading: {e}")
    except (ValueError, EOFError, MemoryError, RecursionError, _Unresolved):
        if partial and f.tell() >= len(data):
            return True
    except Exception as e:   # noqa: BLE001 — a scanner bug: keep what was found, never CLEAN
        res.raise_to(UNCHECKED, f"scanner error in the pickle.load reading ({type(e).__name__})")
        res.__dict__.setdefault("plain", []).append(f"scanner error in the pickle.load reading ({type(e).__name__})")
    finally:
        budget.nested_bytes = max(budget.nested_bytes, pb.nested_bytes)
    # What only this reading found is also listed under `plain` (and what it resolved under `plain_uses`): a runtime
    # caller whose loader is joblib's own (which skips the array bytes) may set exactly these aside. Not serialised.
    plain = res.__dict__.setdefault("plain", [])
    res.__dict__.setdefault("plain_uses", {}).update(scratch.__dict__.get("uses", {}))
    for r in scratch.__dict__.get("plain", ()):   # a nested scan inside this reading
        plain.append(r)
    for verdict, cls, reason in getattr(scratch, "hits", ()):
        if cls == "exec":
            plain.append(f"pickle.load reading (joblib array bytes as opcodes): {reason}")
            res.raise_to(MALICIOUS, plain[-1], cls="exec")
        elif cls == "unresolved":
            plain.append("pickle.load reading (joblib array bytes as opcodes): "
                         "STACK_GLOBAL operands cannot be resolved statically")
            res.raise_to(SUSPICIOUS, plain[-1])
    for r in scratch.__dict__.get("limits", ()):   # a cap inside this reading left its bytes unjudged too
        plain.append(f"pickle.load reading: {r}")
        res.raise_to(UNCHECKED, plain[-1], limit=True)
    if capped and getattr(scratch, "armed", False):
        plain.append(f"opcode cap {pb.max_ops} reached in the pickle.load reading of joblib array bytes")
        res.raise_to(SUSPICIOUS, plain[-1], pin=True, limit=True)
    if hit:
        raise hit
    return False


def _scan(data: bytes, name: str, budget: _Budget, extra_allow: frozenset, depth: int,
          tail_ok: bool, count: int | None = None) -> ArtifactResult:
    """tail_ok (nested loads only): after one complete stream, a later parse failure is
    ignored, because legacy torch appends raw storage bytes after its pickles.
    count: scan exactly this many consecutive streams and treat the rest as raw data
    (legacy torch files, whose layout is known)."""
    res = ArtifactResult(path=name, kind="pickle", sha256=_sha256(data) if depth == 0 else None)
    if not data:
        res.raise_to(UNCHECKED, "empty input, no pickle stream")
        return res
    walker = _Walker(res, budget, extra_allow, depth)
    walker.data = data
    max_ops = budget.max_ops
    stream = io.BytesIO(data)
    total = len(data)
    complete = 0
    capped = False
    nb_start, any_wrapped = budget.nested_bytes, False

    def plain(start, nb0):
        if count is None:   # one pickle.load per stream, from where this stream starts
            _plain_walk(data, start, res, budget, extra_allow, depth, False, nb0)
        else:               # legacy torch: the loader's own sequence of `count` loads from the file start
            _plain_walk(data, 0, res, budget, extra_allow, depth, False, nb_start, loads=count)
    try:
        while stream.tell() < total and (count is None or complete < count):
            start, res.wrapped, nb0 = stream.tell(), False, budget.nested_bytes
            try:
                ok = walker._stream(stream)
            except _Unresolved:
                if res.wrapped or any_wrapped:
                    plain(start, nb0)
                raise
            any_wrapped = any_wrapped or res.wrapped
            if res.wrapped and count is None:
                plain(start, nb0)
            if not ok:
                capped = True
                if depth:
                    res.raise_to(SUSPICIOUS, f"opcode budget {max_ops} exhausted in nested pickle; opcodes unscanned",
                                 pin=True, limit=True)
                    break
                # Cap reached. The rest is NOT walked just to count it (that doubled the worst case).
                res.raise_to(SUSPICIOUS, f"opcode cap {max_ops} reached; "
                             f"{total - getattr(walker, 'cap_pos', stream.tell())} bytes unscanned",
                             pin=True, limit=True)
                break
            complete += 1
        if any_wrapped and count is not None:
            plain(0, nb_start)
        if count is not None and complete < count and not capped:
            res.raise_to(MALICIOUS, f"legacy torch file has {complete} pickle streams, expected {count}")
    except _DeadlineHit:
        pass   # partial: every finding so far stays; the public entry floors the verdict at UNCHECKED
    except _Unresolved as e:
        res.raise_to(UNCHECKED, str(e), limit=isinstance(e, _CapHit))
    except (ValueError, EOFError, MemoryError, RecursionError) as e:
        if not (tail_ok and complete):
            res.error = f"{type(e).__name__}: {e}"
            res.raise_to(MALICIOUS, f"truncated or malformed pickle stream ({res.error})")
    except Exception as e:   # noqa: BLE001 — a scanner bug keeps what was already found (never lowers a MALICIOUS)
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
    return res


# --- containers -------------------------------------------------------------------------

def _carry(res: ArtifactResult, inner: ArtifactResult, label: str) -> None:
    """Copy the structured lists armor reads (limits, unchecked, unjudged, uses) from an inner result."""
    for key in ("limits", "unchecked", "unjudged", "plain"):
        for r in inner.__dict__.get(key, ()):
            res.__dict__.setdefault(key, []).append(f"{label}: {r}")
    for key in ("uses", "plain_uses"):
        if inner.__dict__.get(key):
            res.__dict__.setdefault(key, {}).update(inner.__dict__[key])


def _absorb(res: ArtifactResult, inner: ArtifactResult, label: str) -> None:
    _carry(res, inner, label)
    for r in inner.reasons:
        res.raise_to(inner.verdict, f"{label}: {r}", floor=True)   # its unchecked list was carried above
    if _RANK[inner.verdict] > _RANK[res.verdict]:
        res.verdict = inner.verdict
    for g in inner.globals_seen:
        _note(res.globals_seen, g)
    if inner.error and not res.error:
        res.error = inner.error


def _torch_legacy(data: bytes) -> bool:
    """True when the first pickle stream is exactly the torch magic number."""
    ops = []
    try:
        ops = _first_ops(data)
    except Exception:
        return False
    return (len(ops) == 2 and ops[0][0] in ("LONG", "LONG1", "LONG4") and ops[0][1] == _TORCH_MAGIC
            and ops[1][0] == "STOP")


def _first_ops(data: bytes) -> list:
    ops = []
    for op, arg, _ in _genops(io.BytesIO(data)):
        if op.name in ("PROTO", "FRAME", "MEMOIZE"):
            continue
        ops.append((op.name, arg))
        if op.name == "STOP" or len(ops) > 2:
            break
    return ops


def _descr_has_object(descr) -> bool:
    """True unless the descr is provably object-free (every leaf is a plain typestr)."""
    if isinstance(descr, str):
        return _DTYPE_RE.fullmatch(descr) is None
    if isinstance(descr, list):
        for field_ in descr:
            if not isinstance(field_, tuple) or len(field_) < 2 or _descr_has_object(field_[1]):
                return True
        return False
    return True


class _NpyTooBig(ValueError):
    pass


def _filter_npy_header(text: str) -> str:
    """numpy.lib.format._filter_header: drop the `L` of Python 2 long literals (`(1L,)`), token by token."""
    import tokenize
    tokens, last_num = [], False
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if last_num and tok[0] == tokenize.NAME and tok[1] == "L":
            continue
        tokens.append(tok)
        last_num = tok[0] == tokenize.NUMBER
    return tokenize.untokenize(tokens)


def _npy_header(data: bytes) -> tuple[bool, int]:
    """(has_object, payload offset) from an .npy prefix, as numpy.load(allow_pickle=True) reads it: v1 header up to
    65535 bytes, v2/v3 up to 4 GiB (allow_pickle lifts numpy's 10,000-byte max_header_size), a Python 2 header
    re-read through _filter_header. Raises _NpyTooBig past _NPY_HEADER_HARD, ValueError/SyntaxError when it does
    not parse."""
    major = data[6]
    if major == 1:
        hlen, start = int.from_bytes(data[8:10], "little"), 10
    elif major in (2, 3):
        hlen, start = int.from_bytes(data[8:12], "little"), 12
    else:
        raise ValueError(f"npy format version {major}")
    if hlen > _NPY_HEADER_HARD:
        raise _NpyTooBig(f"npy header of {hlen} bytes exceeds {_NPY_HEADER_HARD}")
    if start + hlen > len(data):
        raise ValueError("npy header runs past the end of the file")
    raw = data[start:start + hlen]
    try:
        text = raw.decode("utf-8" if major == 3 else "latin-1")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    text = text.strip()
    try:
        header = ast.literal_eval(text)
    except SyntaxError:
        if major > 2:
            raise
        header = ast.literal_eval(_filter_npy_header(text).strip())
    if not isinstance(header, dict):
        raise ValueError("npy header is not a dict")
    return _descr_has_object(header["descr"]), start + hlen


def _scan_npy(data: bytes, name: str, budget: _Budget, extra: frozenset, depth: int) -> ArtifactResult:
    res = ArtifactResult(path=name, kind="npy", sha256=_sha256(data) if depth == 0 else None)
    try:
        has_obj, payload = _npy_header(data)
    except _NpyTooBig as e:
        res.raise_to(UNCHECKED, str(e), limit=True)
        return res
    except (ValueError, SyntaxError, KeyError, TypeError, IndexError, MemoryError, RecursionError) as e:
        # nothing was judged: numpy may still read it (its parser differs in corners), so this is not a clean bill
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(UNCHECKED, f"npy header does not parse ({res.error})")
        return res
    start, hlen = payload, 0
    if has_obj:   # np.load(allow_pickle=True) unpickles everything after the header
        # np.load reads ONE pickle and ignores what follows (Python-2-written object arrays, e.g. numpy's own
        # tests/data/py2-np0-objarr.npy, end in a stray "\n"). tail_ok: a parse failure after a complete
        # stream is ignored; a failure inside the first stream, and any later stream that does parse, still count.
        _absorb(res, _scan(data[start + hlen:], name, budget, extra, depth, tail_ok=True),
                "object-array pickle")
    return res


def _scan_zip(data, name: str, budget: _Budget, extra: frozenset, depth: int,
              max_total: int) -> ArtifactResult:
    """Scan every *.pkl (torch >= 1.6: archive/data.pkl) and *.npy (npz) member. All entries
    are visited, duplicates included. Members are read in chunks and capped."""
    # data: bytes, or a seekable binary file object (large files are never read whole)
    is_bytes = isinstance(data, (bytes, bytearray))
    res = ArtifactResult(path=name, kind="other", sha256=_sha256(data) if depth == 0 and is_bytes else None)
    try:
        _scan_zip_members(data, is_bytes, res, budget, extra, depth, max_total)
    except _DeadlineHit:
        pass   # partial; the public entry floors the verdict
    except Exception as e:   # noqa: BLE001 — keep the members already judged
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
    return res


_ZIP_MAX_CD_BYTES = 1 << 20   # also bounds the parse when the entry counts lie (a count field can be forged; the size field is what zipfile walks)
_ZIP_MAX_ENTRIES = 20_000   # real torch zips hold hundreds to low thousands


def _zip_cd_bound(src, is_bytes) -> str | None:
    """The ONE end-of-central-directory bound, shared by the model path and the package path, decided before zipfile
    parses the directory in one uninterruptible call. Version-independent: zipfile builds differ in which record
    they trust (CPython's CVE-2025-8291 fix reads the ZIP64 record at the locator's reloff first and accepts "zip64
    extensible data"; older builds read it at eocd - 76 only), so the bound is the MAX over every record any of them
    could use: the 22-byte end record at the very end, the last end signature in the final 64 KiB, and for each of
    those with a ZIP64 locator before it, the ZIP64 record at the locator's reloff and at eocd - 76 (only the fixed
    56-byte head is read, so extensible data after it changes nothing). A locator with no ZIP64 record at either
    place is UNCHECKED. Counts can be forged; the directory SIZE is what zipfile walks, so both are bounded.
    A reason string when the directory must not be parsed, else None (no end record: zipfile reports the damage)."""
    try:
        if is_bytes:
            size = len(src)

            def read(off, n):
                return bytes(src[off:off + n]) if 0 <= off <= size else b""
        else:
            src.seek(0, 2)
            size = src.tell()

            def read(off, n):
                if off < 0 or off > size:
                    return b""
                src.seek(off)
                return src.read(n)
        tail_at = max(0, size - 65_557)
        tail = read(tail_at, size - tail_at)
        ends = set()
        if len(tail) >= 22 and tail[-22:-18] == b"PK\x05\x06":
            ends.add(len(tail) - 22)
        i = tail.rfind(b"PK\x05\x06")
        if i >= 0 and len(tail) - i >= 22:
            ends.add(i)
        if not ends:
            return None
        entries = cd_size = 0
        for i in ends:
            entries = max(entries, struct.unpack_from("<H", tail, i + 8)[0], struct.unpack_from("<H", tail, i + 10)[0])
            cd_size = max(cd_size, struct.unpack_from("<I", tail, i + 12)[0])
            loc_at = tail_at + i - 20
            loc = read(loc_at, 20) if loc_at >= 0 else b""
            if len(loc) != 20 or loc[:4] != b"PK\x06\x07":
                continue
            reloff = struct.unpack_from("<Q", loc, 8)[0]
            found = False
            for at in {reloff, loc_at - 56}:
                rec = read(at, 56)
                if len(rec) == 56 and rec[:4] == b"PK\x06\x06":
                    found = True
                    entries = max(entries, *struct.unpack_from("<2Q", rec, 24))
                    cd_size = max(cd_size, struct.unpack_from("<Q", rec, 40)[0])
            if not found:
                return "ZIP64 locator present but no ZIP64 end record where any zipfile would look; central directory not bounded"
    except (OSError, ValueError, struct.error, OverflowError):
        return "zip end records unreadable; central directory not bounded"
    if cd_size > _ZIP_MAX_CD_BYTES or entries > _ZIP_MAX_ENTRIES:
        return f"zip central directory too large ({entries} entries, {cd_size} bytes)"
    return None


def _scan_zip_members(data, is_bytes, res, budget, extra, depth, max_total) -> None:
    big = _zip_cd_bound(data, is_bytes)
    if big:
        res.kind = "zip"
        res.raise_to(UNCHECKED, big, limit=True)
        return
    try:
        zf = zipfile.ZipFile(io.BytesIO(data) if is_bytes else data)
        infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError, RuntimeError) as e:
        res.error = f"{type(e).__name__}: {e}"
        res.kind = "zip"
        res.raise_to(SUSPICIOUS, f"zip container does not parse ({res.error})", unjudged=True)
        return
    extracted = 0
    with zf:
        for info in infos:
            _dl_tick("zip members", 64)
            lname = info.filename.lower()
            if info.is_dir() or not (lname.endswith(".pkl") or lname.endswith(".npy")):
                continue
            is_npy = lname.endswith(".npy")
            res.kind = "npz" if is_npy and res.kind in ("other", "npz") else "torch-zip"
            if info.flag_bits & 1:
                res.raise_to(UNCHECKED, f"{info.filename}: encrypted member")
                continue
            room = max(0, budget.max_decompressed - budget.decompressed)
            mlimit = min(budget.max_member, room)
            if info.file_size > mlimit:
                res.raise_to(UNCHECKED, f"{info.filename}: member exceeds limit ({info.file_size} bytes declared)",
                             limit=True)
                continue
            if extracted + info.file_size > max_total:
                res.raise_to(UNCHECKED, f"{info.filename}: zip extraction budget exhausted", limit=True)
                continue
            pieces: list[bytes] = []
            got = 0
            problem = None
            try:
                with zf.open(info) as f:
                    while True:
                        _dl_check("zip member decompression")
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        pieces.append(chunk)
                        got += len(chunk)
                        if got > mlimit:
                            problem = "member exceeds limit while reading"
                            break
            except (zipfile.BadZipFile, zlib.error, OSError, EOFError, NotImplementedError, RuntimeError,
                    ValueError, lzma.LZMAError) as e:
                problem = f"member unreadable ({type(e).__name__}: {e})"
            extracted += got
            budget.decompressed += got
            if depth:
                budget.nested_bytes += got
            over = got > mlimit
            if problem:
                res.raise_to(SUSPICIOUS if got and not over else UNCHECKED, f"{info.filename}: {problem}", limit=over,
                             unjudged=not over)
            if not got or over:
                continue
            member = b"".join(pieces)
            pieces.clear()
            if is_npy and member.startswith(b"\x93NUMPY"):
                inner = _scan_npy(member, info.filename, budget, extra, depth)
            elif is_npy:
                inner = ArtifactResult(path=info.filename, kind="npy")
                inner.raise_to(SUSPICIOUS, "member named .npy lacks the numpy magic")
            else:
                inner = _scan(member, info.filename, budget, extra, depth, tail_ok=False)
            _absorb(res, inner, info.filename)


# --- compression ------------------------------------------------------------------------

_UNSUPPORTED_COMPRESSION = ((b"\x04\x22\x4d\x18", "lz4"), (b"\x28\xb5\x2f\xfd", "zstd"),
                            (b"ZF", "joblib-legacy-zlib"), (b"\x1f\x9d", "compress"))


def _sniff_compression(head: bytes) -> str | None:
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh":
        return "bz2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:2] == b"\x5d\x00" and len(head) >= 13 and head[5:13] == b"\xff" * 8:
        return "lzma"
    if len(head) >= 2 and head[0] == 0x78 and head[1] in (0x01, 0x5E, 0x9C, 0xDA):
        return "zlib"
    for magic, label in _UNSUPPORTED_COMPRESSION:
        if head.startswith(magic):
            return "unsupported:" + label
    return None


def _decompress(kind: str, data: bytes, limit: int) -> tuple[bytes, bool]:
    """Decompress at most `limit` bytes, 1 MiB at a time with a deadline check between slices.
    Returns (output, more_was_available)."""
    pieces: list[bytes] = []
    got = 0
    step = 1 << 20
    if kind == "zlib":
        d, rest = zlib.decompressobj(), data
        while got <= limit:
            _dl_check("decompression")
            piece = d.decompress(rest, min(step, limit + 1 - got))
            rest = d.unconsumed_tail
            pieces.append(piece)
            got += len(piece)
            if not piece and not rest:
                break
    else:
        opener = {"gzip": gzip.GzipFile, "bz2": bz2.BZ2File, "xz": lzma.LZMAFile, "lzma": lzma.LZMAFile}[kind]
        with opener(fileobj=io.BytesIO(data)) if kind == "gzip" else opener(io.BytesIO(data)) as f:
            while got <= limit:
                _dl_check("decompression")
                piece = f.read(min(step, limit + 1 - got))
                if not piece:
                    break
                pieces.append(piece)
                got += len(piece)
    out = b"".join(pieces)
    pieces.clear()
    return (out if got <= limit else out[:limit]), got > limit


# --- dispatch ---------------------------------------------------------------------------
# Content decides, never the extension (the extension only nudges raw pickles that lack
# the protocol-2 magic). Adding a format = one sniff rule + one handler.

class _Ctx:
    __slots__ = ("data", "name", "ext", "budget", "extra", "layers")

    def __init__(self, data, name, ext, budget, extra, layers):
        self.data, self.name, self.ext = data, name, ext
        self.budget, self.extra, self.layers = budget, extra, layers


_PICKLE_EXTS = frozenset({".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".sav", ".npy"})
_PROBE_OPS = 100_000
_PROBE_BYTES = 1 << 20


def _mark_layout() -> dict:
    """name -> (items below the MARK, items required above it) for opcodes that pop to a MARK."""
    out = {}
    for op in pickletools.opcodes:
        if pickletools.markobject in op.stack_before:
            i = op.stack_before.index(pickletools.markobject)
            above = [x for x in op.stack_before[i + 1:] if x is not pickletools.stackslice]
            out[op.name] = (i, len(above))
    return out


_MARK_LAYOUT = _mark_layout()


_IDENT_PATH = re.compile(r"\w+(?:\.\w+)*")


def _raw_global_ok(raw: bytes) -> bool:
    """A GLOBAL/INST line the loader can act on: non-empty once cut at the first NUL (which is
    where __import__ stops reading) and valid UTF-8."""
    raw = raw.split(b"\x00", 1)[0]
    if not raw:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # A line the import system could resolve is a dotted identifier path. Prose / YAML / source that merely
    # starts with "c" ("channels:\n  - x", "class Foo:\n") is not a pickle: T6b found 3 such files in real trees.
    return _IDENT_PATH.fullmatch(text) is not None


# opcodes whose pushed value can only be a non-str (anything else may be a str)
_NONSTR_PUSH = frozenset({
    "INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
    "NONE", "NEWTRUE", "NEWFALSE", "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_DICT", "EMPTY_SET",
    "LIST", "TUPLE", "TUPLE1", "TUPLE2", "TUPLE3", "DICT", "FROZENSET",
    "BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"})


class _PrefixEnd(Exception):
    """The C loader would fail here; nothing after this point executes."""


def _looks_like_pickle(data: bytes, partial: bool = False) -> bool:
    """Bounded probe for pickles without a protocol-2 header (proto 0/1, e.g. legacy
    pytorch_model.bin). The loader executes exactly the valid prefix up to its first failure,
    so judge that prefix: walk across streams (STOP does not end the walk; legacy torch has
    several) until the first unknown opcode, framing error, EOF or stack/mark underflow, using
    the C unpickler's stack model (a POP at the mark fence consumes the MARK). Positive iff the
    prefix reaches a global-resolving opcode the loader could act on: GLOBAL/INST with usable
    module and name lines, STACK_GLOBAL on two string pushes, or EXT* when the extension
    registry is non-empty. No STOP and no minimum length is required.
    partial: data is a truncated prefix (compressed input probed on its head), so reaching
    the end of it is not a loader failure: the answer is then positive (scan it all)."""
    if not data:
        return False
    return _probe_prefix(data, partial)


def _probe_prefix(data: bytes, partial: bool) -> bool:
    f = io.BytesIO(data)
    total = len(data)
    n = 0
    ext_live = bool(copyreg._inverted_registry)
    while f.tell() < total:
        stack: list = []          # tags: "N" provably not a str, "?" anything else
        marks: list[int] = []     # stack lengths at each MARK
        memo: dict = {}

        def fence() -> int:
            return marks[-1] if marks else 0

        def pop(k: int) -> list:
            if len(stack) - k < fence():
                raise _PrefixEnd
            taken = stack[len(stack) - k:]
            del stack[len(stack) - k:]
            return taken

        try:
            for op, arg, pos in _genops(f):
                n += 1
                if n >= _PROBE_OPS:
                    return True
                if not n & 1023:
                    _dl_check("pickle probe")
                name = op.name
                if name in ("GLOBAL", "INST"):
                    if name == "INST" and not marks:
                        raise _PrefixEnd   # load_inst calls marker() before reading its lines
                    lines = data[pos + 1:].split(b"\n", 2)
                    if len(lines) < 3 and partial:
                        return True
                    if len(lines) == 3 and _raw_global_ok(lines[0]) and _raw_global_ok(lines[1]):
                        return True
                    raise _PrefixEnd
                if name == "STACK_GLOBAL":
                    # positive unless both operands are provably not a str; persistent_load,
                    # call, EXT and memo results can be strings
                    if pop(2) != ["N", "N"]:
                        return True
                    raise _PrefixEnd
                if name in _EXT:
                    if ext_live:
                        return True
                    raise _PrefixEnd       # unregistered extension code
                if name == "STOP":
                    pop(1)
                    break
                if name == "MARK":
                    marks.append(len(stack))
                elif name == "POP":
                    if marks and marks[-1] == len(stack):
                        marks.pop()        # C load_pop: a MARK at the top is what gets popped
                    else:
                        pop(1)
                elif name in _MARK_LAYOUT:
                    below, above = _MARK_LAYOUT[name]
                    if not marks:
                        raise _PrefixEnd
                    top = marks.pop()
                    if len(stack) - top < above:
                        raise _PrefixEnd
                    del stack[top:]
                    under = pop(below)
                    if under:              # APPENDS/SETITEMS/ADDITEMS: the container stays
                        stack.extend(under)
                    elif op.stack_after:
                        stack.append("N" if name in _NONSTR_PUSH else "?")
                elif name in ("APPEND", "SETITEM", "BUILD"):
                    _to_mark, n_pop, _n_push = _EFFECTS[name]
                    stack.append(pop(n_pop)[0])   # the target object is pushed back
                elif name == "DUP":
                    stack.extend(pop(1) * 2)
                elif name == "MEMOIZE":
                    if len(stack) <= fence():
                        raise _PrefixEnd
                    memo[len(memo)] = stack[-1]
                elif name in _PUT:
                    if len(stack) <= fence():
                        raise _PrefixEnd
                    memo[arg] = stack[-1]
                elif name in _GET:
                    if arg not in memo:
                        raise _PrefixEnd   # "Memo value not found"
                    stack.append(memo[arg])
                else:
                    _to_mark, n_pop, n_push = _EFFECTS[name]
                    pop(n_pop)
                    stack.extend(("N" if name in _NONSTR_PUSH else "?") * n_push)
        except (_PrefixEnd, ValueError, EOFError, OverflowError, MemoryError):
            return partial and f.tell() >= total
    return partial


def _h_zip(c: _Ctx) -> ArtifactResult:
    return _scan_zip(c.data, c.name, c.budget, c.extra, 0, max(MAX_FILE_BYTES, c.budget.max_decompressed))


def _h_npy(c: _Ctx) -> ArtifactResult:
    return _scan_npy(c.data, c.name, c.budget, c.extra, 0)


def _h_pickle(c: _Ctx) -> ArtifactResult:
    if _torch_legacy(c.data):
        res = _scan(c.data, c.name, c.budget, c.extra, 0, tail_ok=False, count=_TORCH_LEGACY_STREAMS)
        res.kind = "torch-legacy"
        return res
    return _scan(c.data, c.name, c.budget, c.extra, 0, tail_ok=False)


def _h_compressed(c: _Ctx) -> ArtifactResult:
    res = ArtifactResult(path=c.name, kind="compressed")
    ck = _sniff_compression(c.data[:16])
    if ck.startswith("unsupported:"):
        res.raise_to(UNCHECKED, f"compressed with {ck[12:]}; cannot be scanned without a third-party decoder")
        return res
    if c.layers >= _MAX_COMPRESSION_LAYERS:
        res.raise_to(SUSPICIOUS, f"compression nested more than {_MAX_COMPRESSION_LAYERS} layers", limit=True)
        return res
    ext = os.path.splitext(c.name)[1].lower()
    inner_ext = os.path.splitext(os.path.splitext(c.name)[0])[1].lower() if ext in (".gz", ".bz2", ".xz", ".lzma", ".z") else ext
    try:
        probe, more = _decompress(ck, c.data, _PROBE_BYTES)
    except _DeadlineHit:
        return res
    except (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError) as e:
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(SUSPICIOUS, f"{ck} stream does not decompress ({res.error})", unjudged=True)
        return res
    try:
        if _sniff(probe[:16], inner_ext, probe, partial=more) is None:
            res.kind = "other"
            return res
        room = max(0, c.budget.max_decompressed - c.budget.decompressed)
        out, more = _decompress(ck, c.data, room)
        c.budget.decompressed += len(out)
    except _DeadlineHit:
        return res
    except (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError) as e:
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(SUSPICIOUS, f"{ck} stream does not decompress ({res.error})", unjudged=True)
        return res
    if more:
        res.raise_to(UNCHECKED, f"decompressed output exceeds {c.budget.max_decompressed} bytes", limit=True)
        return res
    inner = _dispatch(out, c.name, inner_ext, c.budget, c.extra, c.layers + 1)
    inner.reasons = [f"{ck}: {r}" for r in inner.reasons]
    return inner


# --- shadowed .pyc -------------------------------------------------------------------------
# A pyc in __pycache__ whose header still matches a clean .py is imported WITHOUT recompiling,
# so the only check is to recompile the .py here and compare code objects.

MAX_PYC_BYTES = 32 * 1024 * 1024     # larger pycs are UNCHECKED; bounds marshal.loads on hostile bytes
_MAX_PYC_SOURCE_BYTES = 1024 * 1024   # compile time runs on the hook path
_PYC_MAGIC_NUMBERS = {                # CPython 3.8 .. 3.14 (final releases)
    "3.8": 3413, "3.9": 3425, "3.10": 3439, "3.11": 3495, "3.12": 3531, "3.13": 3571, "3.14": 3627,
}
_PYC_MAGICS = {v: struct.pack("<H", n) + b"\r\n" for v, n in _PYC_MAGIC_NUMBERS.items()}
_KNOWN_PYC_MAGICS = frozenset(_PYC_MAGICS.values()) | {importlib.util.MAGIC_NUMBER}
_PYC_NAME = re.compile(r"^(?P<mod>[^.]+)\.[A-Za-z]+-\d+(?:\.opt-(?P<opt>\d))?\.pyc$")
_PYC_EXEC_NAMES = frozenset({
    # modules (as imported names)
    "subprocess", "os", "posix", "nt", "pty", "ctypes", "socket", "importlib", "runpy",
    "marshal", "pickle", "shutil", "builtins", "__builtins__",
    # callables
    "exec", "eval", "compile", "__import__", "system", "popen", "Popen", "startfile", "run",
    "call", "check_call", "check_output", "getoutput", "getstatusoutput", "import_module",
    "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "posix_spawn", "posix_spawnp",
})


def venv_magic_for(path: str) -> bytes | None:
    """Magic of the Python a venv was built for: pyvenv.cfg `version = 3.X.Y` found at or above
    `path`. None when there is no pyvenv.cfg or the version is not in the 3.8-3.14 table."""
    d = os.path.abspath(os.fspath(path))
    if not os.path.isdir(d):
        d = os.path.dirname(d)
    while True:
        cfg = os.path.join(d, "pyvenv.cfg")
        if os.path.isfile(cfg):
            try:
                with _open_regular(cfg) as f:
                    text = f.read(65536).decode("utf-8", "replace")
            except OSError:
                return None
            for line in text.splitlines():
                key, sep, val = line.partition("=")
                if sep and key.strip().lower() in ("version", "version_info"):
                    m = re.match(r"\s*(3)\.(\d+)", val)
                    if m:
                        return _PYC_MAGICS.get(f"3.{m.group(2)}")
            return None
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def _const_same(a, b) -> bool:
    """Equality for non-code constants that is strict about type, -0.0 and NaN."""
    if type(a) is not type(b):
        return False
    if isinstance(a, (float, complex)):
        return repr(a) == repr(b)
    if isinstance(a, (str, bytes, int, bool, frozenset)) or a is None or a is Ellipsis:
        return a == b
    return False


def _code_diff(a, b) -> str | None:
    """First difference between two code objects, or None. co_filename and the line tables
    are ignored. Iterative: nesting depth comes from attacker-controlled marshal data."""
    stack = [("<module>", a, b)]
    while stack:
        _dl_tick("pyc code comparison", 16)
        label, x, y = stack.pop()
        for attr in ("co_name", "co_flags", "co_argcount", "co_code", "co_names", "co_varnames",
                     "co_freevars", "co_cellvars", "co_exceptiontable"):
            if getattr(x, attr, None) != getattr(y, attr, None):
                return f"{label}.{attr}"
        if len(x.co_consts) != len(y.co_consts):
            return f"{label}.co_consts"
        pending = list(zip(x.co_consts, y.co_consts))
        while pending:
            ca, cb = pending.pop()
            if isinstance(ca, type(x)) and isinstance(cb, type(y)):
                stack.append((f"{label}.{ca.co_name}", ca, cb))
            elif isinstance(ca, tuple) and isinstance(cb, tuple):
                if len(ca) != len(cb):
                    return f"{label}.co_consts"
                pending.extend(zip(ca, cb))
            elif not _const_same(ca, cb):
                return f"{label}.co_consts"
    return None


def _code_names(code) -> set:
    """Every name referenced by a code object and its nested code (iterative)."""
    names, stack = set(), [code]
    while stack:
        _dl_tick("pyc code walk", 16)
        co = stack.pop()
        names.update(co.co_names)
        pending = list(co.co_consts)
        while pending:
            c = pending.pop()
            if isinstance(c, type(co)):
                stack.append(c)
            elif isinstance(c, tuple):
                pending.extend(c)
    return names


def _pyc_source_for(path: str) -> tuple[str | None, int]:
    """(source path or None, optimize level) for a pyc: PEP 3147 __pycache__/mod.cpython-3XY[.opt-N].pyc
    -> ../mod.py, else the legacy sibling mod.pyc -> mod.py."""
    d, fn = os.path.split(os.path.abspath(path))
    if os.path.basename(d) == "__pycache__":
        m = _PYC_NAME.match(fn)
        if m:
            return os.path.join(os.path.dirname(d), m.group("mod") + ".py"), int(m.group("opt") or 0)
    elif fn.endswith(".pyc"):
        return os.path.join(d, fn[:-1]), 0
    return None, 0


def _scan_pyc_data(data: bytes, path: str, target_magics, use_source: bool = True) -> ArtifactResult:
    res = ArtifactResult(path=path, kind="pyc")
    targets = frozenset(target_magics) if target_magics is not None else frozenset({importlib.util.MAGIC_NUMBER})
    magic = data[:4]
    if len(data) < 4 or data[2:4] != b"\r\n":
        res.raise_to(UNCHECKED, "not a recognisable pyc header")
        return res
    if magic not in targets:
        res.raise_to(CLEAN, "pyc magic is not one this interpreter can load: inert for this interpreter")
        return res
    if magic != importlib.util.MAGIC_NUMBER:
        res.raise_to(UNCHECKED, "pyc is for another Python version (a target venv's): "
                                "cannot be unmarshalled or compared here")
        return res
    if len(data) > MAX_PYC_BYTES:
        res.raise_to(UNCHECKED, f"pyc exceeds {MAX_PYC_BYTES} bytes; not unmarshalled")
        return res
    if len(data) < 16:
        res.raise_to(SUSPICIOUS, "truncated pyc header")
        return res
    flags = struct.unpack("<I", data[4:8])[0]
    try:
        code = marshal.loads(data[16:])
        if not isinstance(code, type(_scan_pyc_data.__code__)):
            raise ValueError("payload is not a code object")
    except (Exception, RecursionError) as e:   # EOFError/ValueError/TypeError/MemoryError/...
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(SUSPICIOUS, f"pyc matches this interpreter but does not unmarshal ({res.error})")
        return res
    src_path, opt = _pyc_source_for(path) if use_source else (None, 0)
    src = None
    if src_path is not None:
        try:
            if os.path.getsize(src_path) > _MAX_PYC_SOURCE_BYTES:
                res.raise_to(UNCHECKED, "source too large to compare")
                return res
            with _open_regular(src_path) as f:
                src = f.read()
            st = os.stat(src_path)
        except OSError:
            src = None
    if src is None:
        names = _code_names(code)
        bad = sorted(names & _PYC_EXEC_NAMES)
        if "getattr" in names and not ({"__builtins__", "builtins"} & names):
            pass
        elif "getattr" in names:
            bad = sorted(set(bad) | {"getattr"})
        if bad:
            res.raise_to(SUSPICIOUS, f"no sibling .py to compare and the code references {', '.join(bad)}")
        return res
    # compile() cost grows with scope NESTING (symbol tables, closure cells), not bytes: parse once (at the
    # parse rate), measure the nesting, budget the compile at the parse rate up to _COMPILE_FLAT_DEPTH and
    # at the worst measured rate past it, then compile the tree (same code objects as compile(src)).
    late = _dl_too_large(len(src))
    if late:
        res.raise_to(UNCHECKED, f"sibling source {late}")
        return res
    try:
        tree = ast.parse(src, src_path)
        depth = _scope_depth(tree)
        late = _dl_too_large(len(src), _PARSE_S_PER_BYTE if depth <= _COMPILE_FLAT_DEPTH else _COMPILE_S_PER_BYTE)
        if late:
            res.raise_to(UNCHECKED, f"sibling source {late} (scope nesting {depth})")
            return res
        want = compile(tree, src_path, "exec", dont_inherit=True, optimize=opt)
    except (Exception, RecursionError) as e:   # SyntaxError, ValueError (NUL), MemoryError, ...
        res.raise_to(UNCHECKED, f"sibling source does not compile here ({type(e).__name__})")
        return res
    diff = _code_diff(code, want)
    if diff is None:
        return res
    # Would Python use this pyc as-is? Timestamp pyc: only if mtime/size match. Hash pyc:
    # unchecked always; checked only if the stored hash matches the source's. Legacy sibling
    # form (mod.pyc) is run or loaded without any source validation.
    if os.path.basename(os.path.dirname(os.path.abspath(path))) != "__pycache__":
        active = True
    elif flags & 1:
        active = (not flags & 2) or data[8:16] == importlib.util.source_hash(src)
    else:
        mtime, size = struct.unpack("<II", data[8:16])
        active = mtime == (int(st.st_mtime) & 0xFFFFFFFF) and size == (len(src) & 0xFFFFFFFF)
    future = False
    if not active and not flags & 1 and os.path.basename(os.path.dirname(os.path.abspath(path))) == "__pycache__":
        # A header dated after the source is never ordinary staleness: it is one os.utime()
        # away from validating, so treat it as the shadow it is.
        future = struct.unpack("<II", data[8:16])[0] > (int(st.st_mtime) & 0xFFFFFFFF)
    if active or future:
        res.raise_to(MALICIOUS, f"pyc {'is dated after its source and would validate after a touch' if future else 'would be imported as-is'} but differs from {os.path.basename(src_path)} ({diff})")
    else:
        res.raise_to(SUSPICIOUS, f"stale pyc differs from {os.path.basename(src_path)} ({diff}); "
                                 "Python would recompile it, but it is not that source's bytecode")
    return res


def scan_pyc(path: str, *, target_magics: frozenset[bytes] | None = None,
             deadline: float | None = None) -> ArtifactResult:
    """Scan one .pyc. target_magics=None means this interpreter only; the guard passes its own
    magic plus the venv's. Never raises for bad input. `deadline`: see _Scope (marshal.loads and
    compile() themselves cannot be interrupted; they are bounded by MAX_PYC_BYTES/_MAX_PYC_SOURCE_BYTES)."""
    path = os.fspath(path)
    with _Scope(deadline) as sc:
        try:
            _dl_check("not started")
            res = _scan_pyc(path, target_magics)
        except _DeadlineHit:
            res = ArtifactResult(path=path, kind="pyc")
        sc.floor(res)
        return res


def _scan_pyc(path: str, target_magics) -> ArtifactResult:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            res = ArtifactResult(path=path, kind="pyc")
            res.raise_to(UNCHECKED, "not a regular file")
            return res
        if st.st_size > MAX_PYC_BYTES:
            res = ArtifactResult(path=path, kind="pyc")
            res.raise_to(UNCHECKED, f"pyc exceeds {MAX_PYC_BYTES} bytes; not unmarshalled")
            return res
        with _open_regular(path) as f:
            data = f.read(MAX_PYC_BYTES + 1)
    except OSError as e:
        res = ArtifactResult(path=path, kind="pyc", error=f"{type(e).__name__}: {e}")
        res.raise_to(UNCHECKED, f"unreadable ({res.error})")
        return res
    res = _scan_pyc_data(data, path, target_magics)
    res.sha256 = _sha256(data)
    return res


def _h_pyc(c: _Ctx) -> ArtifactResult:
    # A pyc inside a compression layer is not at its on-disk path: no source lookup.
    return _scan_pyc_data(c.data, c.name, None, use_source=c.layers == 0)


# (kind, predicate(head, ext, data_or_None)) in priority order; _HANDLERS maps kind -> handler.
_SNIFF_RULES: list = [
    # numpy.load treats both PK\x03\x04 and the empty-zip EOCD PK\x05\x06 as an NpzFile.
    ("zip", lambda h, e, d: h[:4] in (b"PK\x03\x04", b"PK\x05\x06")),
    ("npy", lambda h, e, d: h.startswith(b"\x93NUMPY")),
    ("compressed", lambda h, e, d: _sniff_compression(h) is not None),
    # Extension only: a pyc magic is also a plausible pickle head (3.8's is `U\r\r\n`), and only
    # a .pyc is importable or runnable as `python x.pyc`.
    ("pyc", lambda h, e, d: e == ".pyc"),
    # site-packages/*.pth path-config files share torch's .pth extension (_virtualenv.pth is "import _virtualenv"):
    # plain text that no loader could read as a pickle is not one (the package scanner judges .pth import lines).
    ("text", lambda h, e, d: e == ".pth" and d is not None and _is_plain_text_not_pickle(d)),
    # IDL save files (scipy.io.readsav) also use .sav: "SR\x00\x04|\x06". No pickle loader can read a stream
    # that opens with S + an unquoted byte, so nothing here would ever execute.
    ("text", lambda h, e, d: e == ".sav" and h[:4] in (b"SR\x00\x04", b"SR\x00\x06")),
    # A 0x80 head alone is not enough: 1 in 256 raw weight blobs and safetensors headers start
    # with it. Without a pickle extension the probe below decides from the executable prefix.
    ("pickle", lambda h, e, d: e in _PICKLE_EXTS or (h[:1] == b"\x80" and d is None)),
    # The loader decides by the head (torch: PK\x03\x04 at offset 0), so a pickle with a zip
    # appended is a pickle: probe the executable prefix before trusting an EOCD at the end.
    ("pickle", lambda h, e, d: d is not None and _looks_like_pickle(d)),
    ("zip", lambda h, e, d: d is not None and zipfile.is_zipfile(io.BytesIO(d))),
]
_CONTROL_BYTES = re.compile(rb"[\x00-\x08\x0b\x0e-\x1f\x7f]")   # NUL, C0 controls but \t \n \f \r


def _is_plain_text_not_pickle(data: bytes) -> bool:
    if len(data) > 256 * 1024 or _CONTROL_BYTES.search(data):
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return not _looks_like_pickle(data)


def _h_text(c: "_Ctx") -> ArtifactResult:
    return ArtifactResult(path=c.name, kind="other")


_HANDLERS: dict = {
    "text": _h_text, "zip": _h_zip, "npy": _h_npy, "compressed": _h_compressed, "pyc": _h_pyc, "pickle": _h_pickle,
}


def _sniff(head: bytes, ext: str, data, partial: bool = False) -> str | None:
    for kind, pred in _SNIFF_RULES:
        try:
            if kind == "pickle" and partial and data is not None and _looks_like_pickle(data, True):
                return kind
            if pred(head, ext, data):
                return kind
        except Exception:
            continue
    return None


def _dispatch(data: bytes, name: str, ext: str, budget: _Budget, extra: frozenset, layers: int) -> ArtifactResult:
    kind = _sniff(data[:16], ext, data)
    if kind is None:
        return ArtifactResult(path=name, kind="other")
    return _HANDLERS[kind](_Ctx(data, name, ext, budget, extra, layers))


def _safe_sha_stream(f) -> str | None:
    """The hash is for corpus lookup only: an I/O error while hashing must not replace a verdict already reached."""
    try:
        return _sha256_stream(f)
    except OSError:
        return None


def _sha256_stream(f) -> str | None:
    f.seek(0, 2)
    if not _sha_fits(f.tell()):
        return None
    h = hashlib.sha256()
    f.seek(0)
    for chunk in iter(lambda: f.read(1 << 20), b""):
        if _dl_past():
            return None
        h.update(chunk)
    return h.hexdigest()


_READ_SLICE = 2 << 20
_ZIP_HANDLE_BYTES = 8 << 20   # zips bigger than this are scanned through the handle: central directory + *.pkl members


def _read_capped(f, n: int, head: bytes = b"") -> bytes:
    """head + up to n more bytes of f, read in 2 MiB slices into one preallocated buffer with a deadline check
    between slices. Always bytes: the handlers hash and compare their input (a bytearray is unhashable)."""
    f.seek(len(head))   # position-independent: the continuation always starts right after `head`, wherever the cursor was
    buf = bytearray(len(head) + max(n, 0))
    buf[:len(head)] = head
    mv, got = memoryview(buf), len(head)
    while got < len(buf):
        _dl_check("reading the file")
        k = f.readinto(mv[got:min(len(buf), got + _READ_SLICE)])
        if not k:
            break
        got += k
    del mv
    del buf[got:]
    return bytes(buf)


def scan_file(path: str, *, max_bytes: int = MAX_FILE_BYTES, max_ops: int = MAX_PICKLE_OPS,
              extra_allow: frozenset[str] = frozenset(), deadline: float | None = None) -> ArtifactResult:
    """Scan one file, identifying it by content. Never raises for bad input. `deadline`: see _Scope."""
    path = os.fspath(path)
    with _Scope(deadline) as sc:
        try:
            _dl_check("not started")
            res = _scan_file(path, max_bytes, max_ops, extra_allow)
        except _DeadlineHit:
            res = ArtifactResult(path=path, kind="other")
        sc.floor(res)
        return res


_LEGACY_STREAMS_CAP = 64 << 20   # legacy torch: the five pickles are KiB to a few MiB; the raw storages after them are never read


def _legacy_torch_by_handle(f, path: str, head: bytes, max_ops: int, extra_allow: frozenset):
    """A pre-1.6 torch file (magic pickle first) bigger than _ZIP_HANDLE_BYTES: judge its 5 pickle streams with the
    real walker as they are read, never the raw storages after them, so a 500 MB checkpoint costs about one slice.
    Every read seeks to an explicit offset first (the cursor is not trusted). Slices double (2, 4, 8 ... MiB). A
    stream that runs past the bytes read so far is rolled back (verdict, reasons, globals, walker memory, op count)
    and walked again once more bytes are in, so the work stays linear. Every opcode is judged in the order it is
    read: the op cap and the clock both keep what was found before them (a capped prefix is SUSPICIOUS at least,
    never a "truncated stream" MALICIOUS), exactly as the in-memory walk of the same bytes would.
    None when the file is not legacy torch."""
    buf = bytearray(_read_capped(f, 4096 - len(head), head))
    if not _torch_legacy(bytes(buf)):
        return None
    res = ArtifactResult(path=path, kind="torch-legacy")
    budget = _Budget(max_ops)
    walker = _Walker(res, budget, extra_allow, 0)
    done, off, slice_n, eof = 0, 0, _READ_SLICE, False
    res.wrapped = False   # sticky: some stream skipped a joblib array, so the pickle.load reading differs

    def read_more():
        nonlocal buf, slice_n, eof
        _dl_check("reading the file")
        f.seek(len(buf))
        more = f.read(slice_n)
        slice_n = min(slice_n * 2, 16 << 20)
        eof = not more
        buf += more
    try:
        while done < _TORCH_LEGACY_STREAMS:
            snap = (res.verdict, list(res.reasons), list(res.globals_seen), set(walker.seen), walker.bad_flagged,
                    budget.ops, budget.nested_bytes, list(res.__dict__.get("hits", ())))
            data = bytes(buf)
            walker.data, walker.partial = data, not eof
            stream = io.BytesIO(data)
            stream.seek(off)
            try:
                unresolved = None
                try:
                    ok = walker._stream(stream)
                except _Unresolved as u:
                    ok, unresolved = True, u
                if unresolved is not None:
                    res.raise_to(UNCHECKED, str(unresolved), limit=isinstance(unresolved, _CapHit))
                    break
                if not ok:
                    res.raise_to(SUSPICIOUS, f"opcode cap {max_ops} reached in the legacy torch streams; "
                                             f"rest unscanned", pin=True, limit=True)
                    break
                done, off = done + 1, stream.tell()
                continue
            except (ValueError, EOFError) as e:
                if not isinstance(e, _NeedMore) and (stream.tell() < len(data) or eof):
                    # malformed inside what was read, or the file really ends
                    res.error = f"{type(e).__name__}: {e}"
                    res.raise_to(MALICIOUS, "legacy torch file ends before its 5 pickle streams" if eof and
                                 stream.tell() >= len(data) else f"truncated or malformed pickle stream ({res.error})")
                    break
            # the stream runs past the bytes read so far: roll it back, read more, walk it again
            (res.verdict, res.reasons[:], res.globals_seen[:], walker.seen, walker.bad_flagged,
             budget.ops, budget.nested_bytes, hits) = snap
            res.__dict__["hits"] = hits
            if len(buf) >= _LEGACY_STREAMS_CAP:
                res.raise_to(UNCHECKED, f"legacy torch streams exceed {_LEGACY_STREAMS_CAP >> 20} MiB", limit=True)
                break
            read_more()
        # torch.load's own sequence of 5 plain loads (each from the plain reading's previous STOP): partial-aware,
        # re-run from the start with more bytes when it runs off them; past the cap UNCHECKED, never CLEAN
        while res.wrapped:
            nb, hits = budget.nested_bytes, list(res.__dict__.get("hits", ()))
            if not _plain_walk(bytes(buf), 0, res, budget, extra_allow, 0, not eof, 0,
                               loads=_TORCH_LEGACY_STREAMS):
                break
            budget.nested_bytes, res.__dict__["hits"] = nb, hits
            if len(buf) >= _LEGACY_STREAMS_CAP:
                res.raise_to(UNCHECKED, f"pickle.load reading of the legacy torch streams exceeds "
                                        f"{_LEGACY_STREAMS_CAP >> 20} MiB", limit=True)
                break
            read_more()
    except _DeadlineHit:
        pass   # partial: every finding so far stays; the public entry floors the verdict at UNCHECKED
    except (MemoryError, RecursionError) as e:
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(MALICIOUS, f"truncated or malformed pickle stream ({res.error})")
    except _Unresolved as e:
        res.raise_to(UNCHECKED, str(e), limit=isinstance(e, _CapHit))
    except Exception as e:   # noqa: BLE001 — a scanner bug keeps what was already found
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
    res.kind = "torch-legacy"   # as the in-memory route reports it (a joblib wrapper inside sets "joblib")
    res.sha256 = _safe_sha_stream(f)
    return res


def _scan_file(path: str, max_bytes: int, max_ops: int, extra_allow: frozenset) -> ArtifactResult:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            res = ArtifactResult(path=path, kind="other")
            res.raise_to(UNCHECKED, "not a regular file")
            return res
        with _open_regular(path) as f:
            return _scan_open(f, path, st.st_size, max_bytes, max_ops, extra_allow)
    except OSError as e:
        res = ArtifactResult(path=path, kind="other", error=f"{type(e).__name__}: {e}")
        res.raise_to(UNCHECKED, f"unreadable ({res.error})")
        return res


def _scan_handle(f, path: str, *, max_bytes: int = MAX_FILE_BYTES, max_ops: int = MAX_PICKLE_OPS,
                 extra_allow: frozenset[str] = frozenset(), deadline: float | None = None,
                 max_decompressed: int | None = None, max_member: int | None = None) -> ArtifactResult:
    """scan_file's verdict for an already-open binary file `f` (a regular file; read from offset 0; the cursor is left
    anywhere). For the armor shim, which must load from the very handle it scanned. Same deadline/floor/never-raises
    contract as scan_file; `path` only names the result and picks the extension."""
    with _Scope(deadline) as sc:
        try:
            _dl_check("not started")
            try:
                size = os.fstat(f.fileno()).st_size
                res = _scan_open(f, path, size, max_bytes, max_ops, extra_allow, max_decompressed, max_member)
            except OSError as e:
                res = ArtifactResult(path=path, kind="other", error=f"{type(e).__name__}: {e}")
                res.raise_to(UNCHECKED, f"unreadable ({res.error})")
        except _DeadlineHit:
            res = ArtifactResult(path=path, kind="other")
        sc.floor(res)
        return res


def _scan_open(f, path: str, size: int, max_bytes: int, max_ops: int, extra_allow: frozenset,
               max_decompressed: int | None = None, max_member: int | None = None) -> ArtifactResult:
    """The body of scan_file once the file is open (`size` from stat). Raises OSError for the caller to report."""
    ext = os.path.splitext(path)[1].lower()
    f.seek(0)
    head = f.read(16)
    if size > min(max_bytes, _ZIP_HANDLE_BYTES) and head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        # Big zip: only the central directory and the *.pkl / *.npy members matter. Read those through
        # the file handle under the member caps; never the whole file (models are 100 MiB to GiB).
        budget = _Budget(max_ops, max_decompressed, max_member)
        res = _scan_zip(f, path, budget, extra_allow, 0, max(MAX_FILE_BYTES, budget.max_decompressed))
        res.path = path
        res.sha256 = _safe_sha_stream(f)
        return res
    if size > _ZIP_HANDLE_BYTES and head[:2] == b"\x80\x02":
        legacy = _legacy_torch_by_handle(f, path, head, max_ops, extra_allow)
        if legacy is not None:
            return legacy
    if size > max_bytes and head.startswith(b"\x93NUMPY"):
        # A non-object .npy is raw numbers after its header: numpy.load never unpickles it, so the header alone
        # judges it at any size. Object dtype keeps the size rule below (its payload is a pickle).
        f.seek(0)
        try:
            has_obj = _npy_header(f.read(min(size, 12 + _NPY_HEADER_HARD)))[0]
        except (ValueError, SyntaxError, KeyError, TypeError, IndexError, MemoryError, RecursionError):
            has_obj = None
        if has_obj is False:
            return ArtifactResult(path=path, kind="npy")
    if size > max_bytes:
        kind = _sniff(head, ext, None) or "other"
        res = ArtifactResult(path=path, kind=kind)
        res.raise_to(UNCHECKED, f"file exceeds size limit ({size} > {max_bytes} bytes)", limit=True)
        return res
    data = _read_capped(f, min(max_bytes, size) + 1 - len(head), head)
    f.seek(len(data))
    grew = len(data) > size or bool(f.read(1))   # one more byte than stat said: it grew while we read
    if grew or len(data) > max_bytes:
        res = ArtifactResult(path=path, kind="other")
        res.raise_to(UNCHECKED, "file grew while reading" if grew else f"file exceeds size limit ({max_bytes} bytes)",
                     limit=not grew)
        return res
    res = _dispatch(data, path, ext, _Budget(max_ops, max_decompressed, max_member), extra_allow, 0)
    res.path = path
    res.sha256 = _sha256(data)
    return res


def scan_bytes(data: bytes, name: str = "<bytes>", *, deadline: float | None = None, max_bytes: int = MAX_FILE_BYTES,
               max_ops: int = MAX_PICKLE_OPS, extra_allow: frozenset[str] = frozenset(),
               max_decompressed: int | None = None, max_member: int | None = None) -> ArtifactResult:
    """scan_file's verdict for bytes already in memory: the same content + `name` (extension) sniff and the same
    in-memory dispatch (pickle, torch zip, legacy torch, joblib, npy, compressed), the same size rule (over
    `max_bytes` is UNCHECKED unless it is a zip or a legacy torch file, which scan_file reads by handle), the same
    deadline floor, and it never raises. The armor shim scans with this, then loads from these very bytes."""
    with _Scope(deadline) as sc:
        try:
            _dl_check("not started")
            res = _scan_bytes(data, name, max_bytes, max_ops, extra_allow, max_decompressed, max_member)
        except _DeadlineHit:
            res = ArtifactResult(path=name, kind="other")
        sc.floor(res)
        return res


def _scan_bytes(data, name: str, max_bytes: int, max_ops: int, extra_allow: frozenset,
                max_decompressed: int | None = None, max_member: int | None = None) -> ArtifactResult:
    if not isinstance(data, bytes):
        data = bytes(data)   # bytearray / memoryview: the handlers hash and compare their input
    ext = os.path.splitext(name)[1].lower()
    head = data[:16]
    if len(data) > max_bytes:
        big_ok = (len(data) > _ZIP_HANDLE_BYTES and head[:4] in (b"PK\x03\x04", b"PK\x05\x06")) or \
                 (len(data) > _ZIP_HANDLE_BYTES and head[:2] == b"\x80\x02" and _torch_legacy(data[:4096]))
        if not big_ok:
            res = ArtifactResult(path=name, kind=_sniff(head, ext, None) or "other")
            res.raise_to(UNCHECKED, f"file exceeds size limit ({len(data)} > {max_bytes} bytes)", limit=True)
            return res
    res = _dispatch(data, name, ext, _Budget(max_ops, max_decompressed, max_member), extra_allow, 0)
    res.path = name
    res.sha256 = _sha256(data)
    return res


# --- git dir ------------------------------------------------------------------------
# `git clone` never copies .git/config or .git/hooks, so the danger is a repo that arrived as
# files (dumper, tarball, wget -r): its config and hooks run on the NEXT git command. Presence of
# a command-running key or an executable hook is SUSPICIOUS; MALICIOUS needs a content signal.
MAX_GIT_CONFIG_BYTES = 1024 * 1024
MAX_GIT_HOOKS = 64
MAX_GIT_HOOK_BYTES = 64 * 1024
_MAX_GIT_INCLUDE_DEPTH = 5
_MAX_GIT_INCLUDES = 16
_MAX_GIT_ENTRIES = 50_000
_MAX_GIT_SIBLINGS = 32
_MAX_GIT_HOOKSPATHS = 4   # distinct core.hooksPath dirs read; more -> UNCHECKED (each can hold 30 x 64 KiB)
_MAX_GIT_EXEC_ANALYSED = 512   # command-valued config entries given the regex + lexer treatment; the rest UNCHECKED

# githooks(5): the only names git ever runs.
GIT_HOOK_NAMES = frozenset({
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
    "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
    "pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
    "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist", "p4-post-changelist",
    "p4-pre-submit", "post-index-change"})
_SOURCED_HOOK_FILES = frozenset({"h", "husky.sh"})   # husky stubs source these

# Keys whose value git runs as a command (or, for url/include, redirects to one). All are honoured
# from a repo-local config except uploadpack.packObjectsHook (protected config only; flagged anyway).
GIT_EXEC_KEYS = frozenset({
    "core.fsmonitor", "core.sshcommand", "core.pager", "core.editor", "core.gitproxy",
    "core.hookspath", "core.askpass", "core.alternaterefscommand", "sequence.editor",
    "gpg.program", "gpg.*.program", "gpg.ssh.defaultkeycommand", "uploadpack.packobjectshook",
    "diff.external", "interactive.difffilter", "credential.helper", "credential.*.helper",
    "filter.*.clean", "filter.*.smudge", "filter.*.process", "diff.*.textconv", "diff.*.command",
    "merge.*.driver", "mergetool.*.cmd", "mergetool.*.path", "difftool.*.cmd", "difftool.*.path",
    "guitool.*.cmd", "browser.*.cmd", "man.*.cmd", "trailer.*.cmd", "trailer.*.command",
    "remote.*.uploadpack", "remote.*.receivepack", "remote.*.vcs", "pager.*", "alias.*",
    "alias.*.command", "submodule.*.update", "tar.*.command", "hook.*.command",
    "sendemail.sendmailcmd", "sendemail.tocmd", "sendemail.cccmd", "sendemail.smtpserver",
    "sendemail.*.sendmailcmd", "sendemail.*.tocmd", "sendemail.*.cccmd", "sendemail.*.smtpserver",
})
GIT_INCLUDE_KEYS = frozenset({"include.path", "includeif.*.path"})
_LFS = {"filter.lfs.clean": {"git-lfs clean -- %f", "git-lfs clean %f"},
        "filter.lfs.smudge": {"git-lfs smudge -- %f", "git-lfs smudge %f",
                              "git-lfs smudge --skip -- %f", "git-lfs smudge --skip %f"},
        "filter.lfs.process": {"git-lfs filter-process", "git-lfs filter-process --skip"}}
GIT_ALLOWED_VALUES = {**_LFS, "core.hookspath": {".husky", ".husky/_", ".githooks"}}
_GIT_BOOLS = frozenset({"", "true", "false", "yes", "no", "on", "off", "0", "1"})
_CRED_NAMED = re.compile(r"^[A-Za-z][\w.-]*(\s+--?[\w=.:-]+)*$")   # git-credential-<name> from PATH

# Hook managers are recognised by the SHAPE of the file they generate, never by a keyword: a
# marker word in an otherwise unknown script launders nothing.
_PC_HEAD = ("#!/usr/bin/env bash", "# File generated by pre-commit: https://pre-commit.com")
_PC_TAIL = (
    '', 'HERE="$(cd "$(dirname "$0")" && pwd)"', 'ARGS+=(--hook-dir "$HERE" -- "$@")', '',
    'if [ -x "$INSTALL_PYTHON" ]; then', '    exec "$INSTALL_PYTHON" -mpre_commit "${ARGS[@]}"',
    'elif command -v pre-commit > /dev/null; then', '    exec pre-commit "${ARGS[@]}"', 'else',
    "    echo '`pre-commit` not found.  Did you forget to activate your virtualenv?' 1>&2",
    '    exit 1', 'fi')
_HUSKY_STUB = re.compile(r'\A#!/usr/bin/env sh\n\. "(?:\$\(dirname "\$0"\)|\$\{0%/\*\})/h"\n?\Z')
_HUSKY_H_LINES = tuple(re.compile(p) for p in (
    r'#!/usr/bin/env sh', r'\[ "\$HUSKY" = "2" \] && set -x', r'n=\$\(basename "\$0"\)',
    r's=\$\(dirname "\$\(dirname "\$0"\)"\)/\$n', r'\[ ! -f "\$s" \] && exit 0',
    r'if \[ -f "\$HOME/\.huskyrc" \]; then', r'echo "husky - [^"`$]*"', r'fi',
    r'i="\$\{XDG_CONFIG_HOME:-\$HOME/\.config\}/husky/init\.sh"', r'\[ -f "\$i" \] && \. "\$i"',
    r'\[ "\$\{HUSKY-\}" = "0" \] && exit 0', r'export PATH="node_modules/\.bin:\$PATH"',
    r'sh -e "\$s" "\$@"', r'c=\$\?', r'\[ \$c != 0 \] && echo "husky - \$n script failed \(code \$c\)"',
    r'\[ \$c = 127 \] && echo "husky - command not found in PATH=\$PATH"', r'exit \$c', r''))
_LFS_L2 = re.compile(r'''command -v git-lfs >/dev/null 2>&1 \|\| \{ echo >&2 "[^"`$]*"; exit 2; \}''')
_LFS_L3 = re.compile(r'git lfs (?:pre-push|post-checkout|post-commit|post-merge) "\$@"')
_LH_STRUCT = re.compile(r'(?:then|else|fi|\{|\}|call_lefthook\(\)|esac|set -x|exit 0|'
                        r'if \[ "\$LEFTHOOK(?:_VERBOSE)?" = "(?:0|1|true)"[^;`$|&]*\]; then)')
_LH_CALL = re.compile(r'call_lefthook run "[\w-]+" "\$@"')
_BAD_SHELL = re.compile(r"[;`|]|&&|\$\((?!git rev-parse --show-toplevel\)|uname\b)|\|\||>\s*[^/&\s]")

# Every span below is BOUNDED ({0,512}, {1,256}): an unbounded `[^\n]*?` / `\S*` / `^\s*` re-scanned the rest
# of the line (or, for `\s*` under re.M, the rest of the TEXT) from every start position (T4 review).
def _alt(words) -> str:
    """Regex alternation of literal words (escaped)."""
    return "(?:" + "|".join(re.escape(w) for w in words) + ")"


# Every rule below is BUILT from literal word lists, and its prefilter needs (_RULE_NEEDS) are derived
# from the SAME lists, never hand-listed (T6a review: a hand-listed `/.zsh` silently dropped `.zprofile`).
# All literals are lowercase: the prefilter tests them against the lowercased text.
_FETCH_ALTS = ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod")
_FETCH = _alt(_FETCH_ALTS)
_SHELLS = r"(?:sh|bash|zsh|dash|ksh|ash|python[\d.]*|perl|ruby|node|php|lua|pwsh|powershell)"
_INTERP = rf"(?:(?:/[^\s/]{{0,128}}(?:/[^\s/]{{0,128}}){{0,15}}/)?(?:env\s{{1,16}})?(?P<interp>{_SHELLS})|iex|invoke-expression)"
# (literal head, regex tail): every decode command starts with its head word
_DECODE_ALTS = (("base64", r"\s{1,16}(?:-d|-D|--decode)\b"), ("xxd", r"\s{1,16}-r"),
                ("openssl", r"\s{1,16}(?:enc|base64)\s[^|\n]{0,512}?-d"), ("certutil", r"\s{1,16}-decode"),
                ("basenc", r"\b[^|\n]{0,512}?-d"))
_DECODE = "(?:" + "|".join(re.escape(h) + t for h, t in _DECODE_ALTS) + ")"
_DECODE_HEADS = tuple(h for h, _t in _DECODE_ALTS)
_HOME = r"(?:~|\$\{?HOME\}?|/home/[^/\s\"']{1,256}|/root)"
_SENS_DIRS = (".ssh",)
_SENS_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv")
_SENS = (rf"/(?:{_alt(_SENS_DIRS)}(?=[/\s\"';&|]|$)|{_alt(_SENS_FILES)}(?=[\s\"';&|]|$))")
_SENS_NEEDS = tuple("/" + x for x in _SENS_DIRS + _SENS_FILES)


def _dest(path: str) -> str:
    """A write whose DESTINATION matches `path`: redirect/tee, or the last argument of cp/mv/ln/..."""
    return (rf"(?:(?:>>?|\btee\b(?:\s{{1,16}}-\S{{1,64}}){{0,16}})\s{{0,16}}[\"']?{path}"
            rf"|\b(?:cp|mv|ln|install|sed\s{{1,16}}-i\S{{0,64}}|dd)\b[^\n;&|]{{0,512}}?[\s=][\"']?{path}"
            rf"[^\s;&|\"']{{0,512}}[\"']?[ \t]{{0,64}}(?=$|[;&|\n]))")


_REST = r"(?P<rest>(?:'[^'\n]{0,512}'|\"(?:[^\"\\\n]|\\.){0,512}\"|[^\n;&|)'\"]|(?<=>)&|&(?=>)|['\"]){0,512})"
_EXEC_WORDS = r"(?:sh|bash|zsh|dash|ksh|python[\d.]*|perl|ruby|node|eval|source|iex|invoke-expression)"
_PIPE = ("|",)
_SUBST_OPEN = ("$(", "`", "<(")
_IEX = ("iex",)
_EVAL_WORDS = ("eval", "exec")
_EVAL_DECODERS = (("base64", ""), ("b64decode", ""), ("unhexlify", ""), ("fromhex", ""), ("xxd", r"\s{1,16}-r"),
                  ("codecs.decode", ""))
_SH_C = (("sh", "bash"), ("-c",))
_DEV_NET = tuple(f"/dev/{p}/" for p in ("tcp", "udp"))
_NC_ALTS = ("nc", "ncat", "netcat")
_INTERACTIVE = ("-i",)
_DUP_TO = (">&",)
_PTY_ALTS = ("pty.spawn", "os.dup2(")
_AUTH_KEYS = ("authorized_keys",)
_ETC = ("/etc/",)
_EXT_TRANSPORT = ("ext::",)

# (name, regex, needs): the REGEX LAYER, always run and always kept. needs = groups of literals, one of
# each group present in any text the regex can match (the cheap per-chunk prefilter). The two stdin-exec
# rules carry the interpreter's arguments in group "rest" (quoted strings kept whole, so inline code
# like sh -c '... | sh' is judged), filtered by _stdin_verdict. The structural shell lexer
# (_pipe_exec, below) can only add to what these find. One rule per name.
_RULES = (
    ("fetch piped into a shell/interpreter",
     re.compile(rf"\b{_FETCH}\b[^\n]{{0,512}}?{_alt(_PIPE)}[ \t]{{0,16}}(?:sudo\s{{1,16}}(?:-\S{{1,64}}\s{{1,16}}){{0,16}})?"
                rf"{_INTERP}\b{_REST}", re.I),
     (_FETCH_ALTS, _PIPE)),
    ("fetch substituted into a shell/interpreter",
     re.compile(rf"(?:\b{_EXEC_WORDS}\b|^[ \t]{{0,64}}\.)[^\n]{{0,512}}?{_alt(_SUBST_OPEN)}\s{{0,16}}{_FETCH}\b", re.I | re.M),
     (_FETCH_ALTS, _SUBST_OPEN)),
    ("fetch into iex", re.compile(rf"\b{_alt(_IEX)}\b[^\n]{{0,512}}\b{_FETCH}\b", re.I), (_IEX, _FETCH_ALTS)),
    ("decode piped into exec",
     re.compile(rf"{_DECODE}[^\n]{{0,512}}?{_alt(_PIPE)}[ \t]{{0,16}}(?:sudo\s{{1,16}})?{_INTERP}\b{_REST}", re.I),
     (_DECODE_HEADS, _PIPE)),
    ("decode into eval/exec",
     re.compile(rf"\b{_alt(_EVAL_WORDS)}\b[^\n]{{0,512}}(?:" + "|".join(re.escape(h) + t for h, t in _EVAL_DECODERS) + ")",
                re.I),
     (_EVAL_WORDS, tuple(h for h, _t in _EVAL_DECODERS))),
    ("shell from decoded command substitution",
     re.compile(rf"\b{_alt(_SH_C[0])}\s{{1,16}}{_alt(_SH_C[1])}\s{{1,16}}[\"']?\$\([^)]{{0,512}}?{_DECODE}", re.I),
     (_SH_C[0], _SH_C[1], ("$(",), _DECODE_HEADS)),
    ("reverse shell (/dev/tcp)", re.compile(_alt(_DEV_NET)), (_DEV_NET,)),
    ("reverse shell (nc -e)", re.compile(rf"\b{_alt(_NC_ALTS)}\b[^\n|;]{{0,512}}?\s-[a-z]{{0,16}}[ec]\b"), (_NC_ALTS,)),
    ("reverse shell (bash -i >&)", re.compile(rf"\b(?:ba|z)?sh\s{{1,16}}{_alt(_INTERACTIVE)}\s{{0,16}}{_alt(_DUP_TO)}"),
     (_INTERACTIVE, _DUP_TO)),
    ("reverse shell (pty.spawn/dup2)",
     re.compile(rf"{re.escape(_PTY_ALTS[0])}|{re.escape(_PTY_ALTS[1])}[^)]{{0,512}}\)[\s\S]{{0,200}}(?:/bin/(?:ba)?sh|pty\.spawn)"),
     (_PTY_ALTS,)),
    ("write to ~/.ssh or shell rc", re.compile(_dest(rf"{_HOME}{_SENS}"), re.M), (_SENS_NEEDS,)),
    ("write to authorized_keys", re.compile(_dest(rf"[^\s;&|\"']{{0,512}}{_alt(_AUTH_KEYS)}"), re.M), (_AUTH_KEYS,)),
    ("write under /etc", re.compile(_dest(_alt(_ETC)), re.M), (_ETC,)),
    ("ext:: transport", re.compile(rf"\b{_alt(_EXT_TRANSPORT)}"), (_EXT_TRANSPORT,)),
)
GIT_CONTENT_SIGNALS = tuple((n, rx) for n, rx, _needs in _RULES)
_RULE_NEEDS = {n: needs for n, _rx, needs in _RULES}
_PREFILTER = True   # tests switch it off to prove the prefilter never changes an answer
# rules whose span may cross a newline: run over the whole (capped) text, not per line chunk
_CROSS_LINE_RULES = frozenset({"shell from decoded command substitution", "reverse shell (pty.spawn/dup2)",
                               "fetch substituted into a shell/interpreter"})
_SHELL_FAMILY = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_REDIRECT = re.compile(r"\d*(?:>>?|&>>?|>&)\s*\S*|\d*<<?-?\s*\S*")
_PWSH_INLINE = frozenset({"-c", "-command", "-e", "-enc", "-encodedcommand"})


def _script_like(tok: str) -> bool:
    t = tok.strip("'\"")
    return "/" in t or t.lower().endswith(_SCRIPT_EXT)


def _stdin_verdict(interp: str, rest: str) -> tuple[bool, str | None]:
    """(reads_stdin, inline_code). INVERTED rule: a fetch piped into an interpreter is stdin
    execution UNLESS the first non-option argument is confidently a script operand (has a `/` or a
    script extension; python `-m module`), the code is inline (-c/-e/--eval/--print: returned for
    scanning), or stdin is redirected from elsewhere. Redirects of the output (`>/dev/null 2>&1`)
    and option arguments (`-eo pipefail`, `-r json`) do not make it a script."""
    if re.search(r"(?<![>&\d])<", rest):
        return False, None   # stdin replaced by a file or heredoc: not the fetched bytes
    rest = _REDIRECT.sub(" ", rest)
    fam = interp.lower().rstrip("0123456789.")
    toks = rest.split()
    sflag, i = False, 0
    while i < len(toks):
        t = toks[i]
        low = t.lower()
        if t == "--":
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            return (sflag or nxt is None or not _script_like(nxt)), None
        if t == "-":
            return True, None
        if fam in ("pwsh", "powershell") and low.startswith("-"):
            if low in _PWSH_INLINE:
                nxt = toks[i + 1] if i + 1 < len(toks) else ""
                return (True, None) if nxt == "-" else (False, " ".join(toks[i + 1:]))
            if low in ("-f", "-file"):
                return False, None
            i += 1
            continue
        if not t.startswith(("-", "+")):
            return (sflag or not _script_like(t)), None
        if t.startswith("--"):
            if fam == "node" and t in ("--eval", "--print"):
                return False, " ".join(toks[i + 1:])
            i += 1
            continue
        if t.startswith("+"):
            i += 1
            continue
        cl = t[1:]
        if fam in _SHELL_FAMILY:
            if "c" in cl:
                return False, " ".join(toks[i + 1:])
            if "n" in cl:
                return False, None   # syntax check only, nothing runs
            if "s" in cl:
                sflag = True
            if cl.endswith(("o", "O")):
                i += 1
        elif fam == "python":
            if "m" in cl:
                return False, None
            if "c" in cl:
                return False, " ".join(toks[i + 1:])
            if cl.endswith(("W", "X")) and len(cl) == 1:
                i += 1
        elif fam in ("perl", "ruby"):
            if "e" in cl or "E" in cl:
                return False, " ".join(toks[i + 1:])
            if fam == "ruby" and cl.endswith("r"):
                i += 1
        elif fam == "node":
            if "e" in cl or "p" in cl:
                return False, " ".join(toks[i + 1:])
            if cl.endswith("r"):
                i += 1
        elif fam == "php":
            if "r" in cl:
                return False, " ".join(toks[i + 1:])
            if "f" in cl:
                return False, None
        i += 1
    return True, None



_REGEX_LINE_MAX = 4 * 1024     # the regex layer reads at most this much of one line (rest: SUSPICIOUS note)
_REGEX_CHUNK = 4 * 1024        # lines are judged in ~4 KiB chunks so the deadline is checked between them
_REGEX_TEXT_MAX = 64 * 1024    # per text: a hook (MAX_GIT_HOOK_BYTES) or one git config value
_LONG_LINE_NOTE = f"a line longer than {_REGEX_LINE_MAX // 1024} KiB was only partly scanned"


def _regex_prep(text: str):
    """-> (chunks, note). Whole-line `#` comments are blanked (round 3), each line is cut at
    _REGEX_LINE_MAX, and lines are joined into chunks of about _REGEX_CHUNK."""
    chunks, cur, size, note = [], [], 0, None
    for k, line in enumerate(text.split("\n")):
        if not k & 1023:
            _dl_tick("git content regexes", 64)
        if len(line) > _REGEX_LINE_MAX:
            line, note = line[:_REGEX_LINE_MAX], _LONG_LINE_NOTE
        if line.lstrip(" \t").startswith("#"):
            line = ""
        cur.append(line)
        size += len(line) + 1
        if size >= _REGEX_CHUNK:
            chunks.append("\n".join(cur))
            cur, size = [], 0
    if cur:
        chunks.append("\n".join(cur))
    return chunks, note


# The same needs as compiled alternations (one C-level scan per group instead of a Python loop per word),
# and _ANY_NEED: the union of every rule's FIRST group. Text with none of them cannot match any rule.
_RULE_NEEDS_RX = {n: tuple(re.compile(_alt(grp)) for grp in needs) for n, needs in _RULE_NEEDS.items()}
_ANY_NEED = re.compile(_alt(sorted({w for needs in _RULE_NEEDS.values() for w in needs[0]}, key=len, reverse=True)))


def _rule_needs_met(name: str, low: str) -> bool:
    return not _PREFILTER or all(rx.search(low) for rx in _RULE_NEEDS_RX.get(name, ()))


def _rule_hit(name: str, rx, chunk: str, out: list, depth: int, judged: set) -> bool:
    for m in rx.finditer(chunk):
        _dl_tick("git content regexes", 64)
        rest, interp = m.groupdict().get("rest"), m.groupdict().get("interp")
        if rest is not None:
            rest = re.split(r"\s#", " " + rest, maxsplit=1)[0]   # a trailing shell comment
        if rest is not None and interp:
            reads, inline = _stdin_verdict(interp, rest)
            if not reads:
                # code comes from the arguments, not the fetched bytes: judge that code itself, ONCE
                # per distinct program text (no rescan of the rest of the line: that was cubic)
                if inline and depth < 2 and inline not in judged:
                    judged.add(inline)
                    sub: list = []
                    _regex_layer(inline, sub, depth + 1, judged)
                    for n2 in sub:
                        if n2 not in out:
                            out.append(n2)
                continue
        return True
    return False


def _regex_layer(text: str, out: list, _depth: int = 0, judged: set | None = None) -> str | None:
    """The regex layer: appends signal names to the CALLER's `out` (a deadline raise keeps what was
    found). Returns a note when part of a line went unread."""
    judged = set() if judged is None else judged
    if _PREFILTER and len(text) <= _REGEX_LINE_MAX and not _ANY_NEED.search(text.lower()):
        return None   # short text (no line cut, so no note) with no rule's needle: prep would only remove text
    chunks, note = _regex_prep(text)
    lows = [c.lower() for c in chunks]
    if _PREFILTER and not any(_ANY_NEED.search(lw) for lw in lows):
        return note
    whole = None
    for name, rx in GIT_CONTENT_SIGNALS:
        if name in out:
            continue
        if name in _CROSS_LINE_RULES:
            if whole is None:
                whole = "\n".join(chunks)
            targets = [(whole, "\n".join(lows))]
        else:
            targets = zip(chunks, lows)
        for chunk, low in targets:
            if not _rule_needs_met(name, low):
                continue
            _dl_check("git content regexes")
            if _rule_hit(name, rx, chunk, out, _depth, judged):
                if name not in out:
                    out.append(name)
                break
    return note


def _regex_signals(text: str, _depth: int = 0) -> list[str]:
    """The regex layer's signal names (whole-line `#` comments do not count)."""
    out: list = []
    _regex_layer(text, out, _depth)
    return out


# ---- stdin-exec: the structural rule ----------------------------------------------------
# A fetch/decode whose output reaches an interpreter's stdin (a later stage of the same pipeline,
# through sudo/env/exec/xargs/... prefixes, subshells, { } groups and loops) is MALICIOUS unless
# exactly one of these holds:
#   (a) the first operand is a script path: has a `/` or a script extension, and is not `-` and not
#       /dev/*, /proc/* (/dev/stdin, /dev/fd/N, /proc/*/fd/N, <(...));
#   (b) python `-m <module>` (a real option, not text inside -X/-W's argument; REPL-style modules
#       such as `code`, `asyncio` and stdin-path arguments excluded);
#   (c) shell `-n` (noexec), not with -c and not with -i (interactive shells ignore -n);
#   (d) inline code (-c/-e/-E/--eval/-p/--print/-r, pwsh -Command <code>) that contains no
#       primitive which EXECUTES data (eval/exec/compile/Function/iex/Invoke-Expression/system/
#       subprocess/source of stdin, or, in shell code, an interpreter, `eval` or a `$…` word in
#       command position). Merely READING stdin (json.load(sys.stdin), STDIN.read) is not exec.
# Redirects never exempt: `< /dev/stdin`, `<&0`, `<<<"$(cat)"`, heredocs all still see the bytes.
# Option letters that take an argument end the cluster (python W X; perl M m I x; ruby r I; php d;
# node r; shell o O), and any option argument that is a stdin path is MALICIOUS. A flag that makes
# the interpreter read stdin after its code (python -i, node -i, php -a, pwsh -NoExit, shell -s)
# voids (a)/(b)/(d).
_FETCH_RX = re.compile(rf"\b{_FETCH}\b", re.I)
_DECODE_RX = re.compile(_DECODE, re.I)
_SHELL_RX = re.compile(r"^(?:r?bash|sh|dash|zsh|ksh\d*|mksh|ash|yash|posh|fish|t?csh)[\d.]*$")
_FAMILIES = (("shell", _SHELL_RX), ("python", re.compile(r"^(?:python|pypy)[\d.]*m?$")),
             ("perl", re.compile(r"^perl[\d.]*$")), ("ruby", re.compile(r"^ruby[\d.]*$")),
             ("node", re.compile(r"^(?:node|nodejs)[\d.]*$")), ("php", re.compile(r"^php[\d.]*(?:-cli)?$")),
             ("lua", re.compile(r"^(?:lua[\d.]*|luajit)$")), ("pwsh", re.compile(r"^(?:pwsh|powershell)$")),
             ("iex", re.compile(r"^(?:iex|invoke-expression)$")))
_SCRIPT_EXT = (".sh", ".bash", ".zsh", ".ksh", ".py", ".pyw", ".pl", ".pm", ".rb", ".js", ".mjs", ".cjs",
               ".ts", ".ps1", ".psm1", ".php", ".lua")
_PY_REPL_MODS = frozenset({"code", "asyncio", "pdb", "idlelib", "IPython", "ptpython", "bpython", "runpy",
                           "pip"})
# prefix command -> option letters that take an argument (attached or as the next word)
_PREFIXES = {"sudo": "CDghpRrTtUu", "doas": "Cu", "env": "uCSP", "exec": "a", "xargs": "adEILnPs",
             "nice": "n", "ionice": "cnp", "stdbuf": "ioe", "timeout": "sk", "nohup": "", "command": "",
             "builtin": "", "time": "fo", "setsid": "", "unbuffer": "", "busybox": "", "chrt": "",
             "taskset": "", "su": "cgls", "runuser": "gu"}
_PREFIX_OPERANDS = {"timeout": 1, "chrt": 1, "taskset": 1}
_PREFIX_LONG_ARG = frozenset({"--user", "--group", "--chdir", "--prompt", "--role", "--type", "--host",
                              "--close-from", "--command-timeout", "--other-user", "--unset",
                              "--split-string", "--arg-file", "--delimiter", "--max-args", "--max-procs",
                              "--max-lines", "--max-chars", "--eof", "--adjustment", "--signal",
                              "--kill-after", "--input", "--output", "--error", "--command", "--shell"})
_KEYWORDS = frozenset({"!", "do", "then", "else", "elif", "time"})
_OPEN_KW = frozenset({"if", "while", "until", "for", "case", "select"})
_CLOSE_KW = frozenset({"}", "done", "fi", "esac"})
_REDIR_OP = re.compile(r"\d*(?:<<<|<<-|<<|<>|<&|>&|>>|>\||&>>|&>|<|>)")
_EXEC_PRIM = re.compile(
    r"(?<![.\w])(?:exec|eval|compile|execfile|instance_eval|class_eval|module_eval|loadstring|load|dofile|"
    r"loadfile|create_function|run_path|run_module)\s*\("
    r"|\b(?:instance_|class_|module_)?eval\b|\binteract\s*\(|\b(?:new\s+)?Function\s*\(|\bvm\.\w+|\brunIn(?:This|New)?Context\b"
    r"|\b(?:pickle|cPickle|marshal|dill|cloudpickle)\.loads?\s*\("
    r"|\bos\.(?:system|popen|exec\w*|spawn\w*)\b|\bsubprocess\b|\bpty\.spawn\b|\bchild_process\b"
    r"|\b(?:execSync|spawnSync|execFileSync|shell_exec|passthru|proc_open|popen|pcntl_exec)\b"
    r"|\bIO\.popen\b|\bKernel\.(?:exec|system|spawn)\b|\bOpen3\b|\b(?:system|exec|spawn)\b\s*[(<$'\"\w]"
    )
_STDIN_INCLUDE = re.compile(r"\b(?:do|require(?:_once)?|include(?:_once)?|load|source|import|run_path|dofile|"
                            r"loadfile)\b[^;\n]{0,200}?(?:/dev/stdin|/dev/fd/|/proc/\S*/fd/|php://stdin)")
_STR_LIT = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_PWSH_PRIM = re.compile(r"\biex\b|invoke-expression|invoke-command|\[scriptblock\]::create|\.invoke\s*\(|"
                        r"invokescript|&\s*[\$(\[{]|\bstart-process\b|\bsaps\b|\bstart-job\b|\badd-type\b", re.I)


_LEX_MAX_BYTES = 12 * 1024   # the lexer reads at most this much of one text (ruling: <= 16 KiB)
_LEX_STEPS_PER_BYTE = 8      # total lexing work allowed, across all nesting, per byte of input
_LEX_MAX_DEPTH = 8
_LEX_NOTE = "shell lexer budget exceeded"


class _LexBudget(Exception):
    pass


_PLAIN = {"code": re.compile(r"[^\\'\"`$()<>#\n]*"), "arith": re.compile(r"[^\\'\"`$()<>#\n]*"),
          "sub": re.compile(r"[^\\'\"`$()<>#\n]*"), "paren": re.compile(r"[^\\'\"`$()<>#\n]*"),
          "dq": re.compile(r'[^\\"$`]*'), "bt": re.compile(r"[^\\`]*"), "sqe": re.compile(r"[^\\']*"),
          "sq": re.compile(r"")}
_SPECIAL = {"code": "\\'\"`$()<>#\n", "arith": "\\'\"`$()<>#\n", "sub": "\\'\"`$()<>#\n",
            "paren": "\\'\"`$()<>#\n", "dq": '\\"$`', "bt": "\\`", "sqe": "\\'", "sq": "'"}
_WORD_PLAIN = re.compile(r"[^\s|;&()<>\\'\"$`]+")


class _Pairs:
    """One forward pass over `text` (no rescans): the index closing every quote / `$(` / `(` /
    `<(` / backtick opener, and heredoc bodies keyed by the newline that starts them. An opener
    left open at the end closes at its own line's end (sh would stop at that syntax error)."""
    __slots__ = ("text", "close", "skip", "bodies", "nls")

    def __init__(self, text: str):
        self.text, self.close, self.skip, self.bodies = text, {}, {}, {}
        self.nls = [m.start() for m in re.finditer("\n", text)]
        n, i, stack, pending = len(text), 0, [], []
        close = self.close
        while i < n:
            top = stack[-1][0] if stack else "code"
            c = text[i]
            if c not in _SPECIAL[top]:
                i = _PLAIN[top].match(text, i).end()
                if i >= n:
                    break
                c = text[i]
            if top == "sq":
                j = text.find("'", i)
                if j < 0:
                    break
                close[stack.pop()[1]] = j
                i = j + 1
                continue
            if top in ("dq", "bt", "sqe"):
                if c == "\\":
                    i += 2
                    continue
                end = {"dq": '"', "bt": "`", "sqe": "'"}[top]
                if c == end:
                    close[stack.pop()[1]] = i
                elif top == "dq" and c == "$" and text[i + 1:i + 2] == "(":
                    i = self._open_sub(stack, i)
                    continue
                elif top == "dq" and c == "`":
                    stack.append(("bt", i))
                i += 1
                continue
            # shell code: top level, $( ), ( ), <( ), $(( ))
            if c == "\\":
                i += 2
            elif c == "'":
                stack.append(("sq", i))
                i += 1
            elif c == '"' or c == "`":
                stack.append(("dq" if c == '"' else "bt", i))
                i += 1
            elif c == "$" and text[i + 1:i + 2] == "'":
                stack.append(("sqe", i))
                i += 2
            elif c == "$" and text[i + 1:i + 2] == "(":
                i = self._open_sub(stack, i)
            elif c in "<>" and text[i + 1:i + 2] == "(":
                stack.append(("sub", i))
                i += 2
            elif c == "(":
                stack.append(("paren", i))
                i += 1
            elif c == ")":
                if stack:
                    close[stack.pop()[1]] = i
                i += 1
            elif c == "#" and top != "arith" and (i == 0 or text[i - 1] in " \t\n;|&()"):
                j = text.find("\n", i)
                i = n if j < 0 else j
            elif c == "<" and top != "arith" and text[i:i + 2] == "<<" and text[i + 2:i + 3] != "<":
                i += 2
                tabs = text[i:i + 1] == "-"
                i += tabs
                while i < n and text[i] in " \t":
                    i += 1
                s0 = i
                while i < n and text[i] not in " \t\n;|&()<>":
                    i += 1
                raw = text[s0:i]
                pending.append((re.sub(r"[\"'\\\\]", "", raw), tabs, bool(re.search(r"[\"'\\\\]", raw))))
            elif c == "\n" and pending:
                nl, i, got = i, i + 1, []
                for delim, tabs, quoted in pending:
                    b0 = i
                    while i < n:
                        e = text.find("\n", i)
                        e = n if e < 0 else e
                        line = text[i:e]
                        if (line.lstrip("\t") if tabs else line) == delim:
                            got.append((quoted, text[b0:i].rstrip("\n")))
                            i = e + 1
                            break
                        i = e + 1
                    else:
                        got.append((quoted, text[b0:n]))
                self.skip[nl], self.bodies[nl], pending = min(i, n), got, []
            else:
                i += 1
        # openers still on the stack close at their line's end: end() falls back to eol()

    def _open_sub(self, stack: list, i: int) -> int:
        if self.text[i + 2:i + 3] == "(":   # $(( )): the arith opener closes at the second `)`
            stack.append(("arith", i))
            stack.append(("paren", i + 2))
            return i + 3
        stack.append(("sub", i))
        return i + 2

    def eol(self, i: int) -> int:
        k = bisect.bisect_left(self.nls, i)
        return self.nls[k] if k < len(self.nls) else len(self.text)

    def end(self, i: int) -> int:
        """Closing index for the opener at i (an opener the pass saw as plain text: its line end)."""
        return self.close.get(i) or self.eol(i)


def _past(text: str, j: int) -> int:
    """Position after a closer at j; an opener that fell back to its line end stops AT the newline."""
    return j + 1 if j < len(text) and text[j] != "\n" else j


def _sh_word(P: _Pairs, i: int, subs: list) -> tuple[str, int]:
    """One shell word from text[i]: quotes removed, $(...) and `...` kept whole and their insides
    recorded in `subs`. Linear: every opener jumps straight to its precomputed close."""
    text, buf, n = P.text, [], len(P.text)
    while i < n:
        c = text[i]
        if c in " \t\n|;&()<>":
            break
        if c == "\\":
            buf.append(text[i + 1:i + 2].replace("\n", ""))
            i += 2
        elif c == "'" or (c == "$" and text[i + 1:i + 2] == "'"):
            j = P.end(i)
            buf.append(text[i + 1 + (c == "$"):j])
            i = _past(text, j)
        elif c == '"':
            j, k, part = P.end(i), i + 1, []
            while k < j:
                d = text[k]
                if d == "\\":
                    part.append(text[k + 1:k + 2])
                    k += 2
                elif (d == "$" and text[k + 1:k + 2] == "(") or d == "`":
                    e = min(P.end(k), j)
                    subs.append(text[k + (1 if d == "`" else 2):e])
                    part.append(text[k:e + 1])
                    k = e + 1
                else:
                    part.append(d)
                    k += 1
            buf.append("".join(part))
            i = _past(text, j)
        elif (c == "$" and text[i + 1:i + 2] == "(") or c == "`":
            j = P.end(i)
            subs.append(text[i + (1 if c == "`" else 2):j])
            buf.append(text[i:j + 1])
            i = _past(text, j)
        else:
            m = _WORD_PLAIN.match(text, i)
            j = m.end() if m else i + 1
            buf.append(text[i:j])
            i = j
    return "".join(buf), i


_NO = ()


def _sh_commands(P: _Pairs, subs: list) -> list:
    """Simple commands, in order: tuples (start, end, words, redirs, term, bodies); term is the
    control operator that ended it (| || & && ; ( ) "\\n" or ""), bodies [(quoted, heredoc body)]."""
    text = P.text
    out, n, i, owners = [], len(text), 0, []
    start, words, redirs, bodies = 0, _NO, _NO, _NO
    while i < n:
        c = text[i]
        if c == " " or c == "\t":
            i += 1
            continue
        if c == "\n" or c in "|&;()":
            if c == "\n":
                term, j = "\n", i + 1
            else:
                two = text[i:i + 2]
                term = two if two in ("||", "&&") else c
                j = i + len(term)
            out.append((start, j if c != "\n" else i, words, redirs, term, bodies))
            words, redirs, bodies = _NO, _NO, _NO
            if c == "\n" and i in P.skip:
                for owner, body in zip(owners, P.bodies[i]):
                    owner.append(body)
                j = P.skip[i]
            if c == "\n":
                owners = []
            i = start = j
            continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;|&()"):
            i = P.eol(i)
            continue
        if c in "<>" and text[i + 1:i + 2] == "(":
            k = P.end(i)
            subs.append(text[i + 2:k])
            if words is _NO:
                words = []
            words.append("/dev/fd/63")   # what bash hands the command for <(...)
            i = _past(text, k)
            continue
        m = _REDIR_OP.match(text, i) if c in "<>&0123456789" else None
        if m and (m.group()[-1] in "<>&|" or m.group().endswith(("<<-", "<<<"))):
            i = m.end()
            while i < n and text[i] in " \t":
                i += 1
            target, i = _sh_word(P, i, subs)
            op = m.group().lstrip("0123456789")
            if redirs is _NO:
                redirs = []
            redirs.append((op, target))
            if op in ("<<", "<<-"):
                if bodies is _NO:
                    bodies = []
                owners.append(bodies)
            continue
        w, j = _sh_word(P, i, subs)
        if j == i:
            j += 1
        else:
            if words is _NO:
                words = []
            words.append(w)
        i = j
    out.append((start, n, words, redirs, "", bodies))
    return out


def _stdin_path(t: str) -> bool:
    p = re.sub(r"/+", "/", t.strip())
    return p == "-" or bool(re.match(r"/(?:dev|proc)(?:/|$)", p)
                            or re.search(r"(?:^|/)(?:dev/(?:stdin|fd/|tty)|proc/[^/]+/fd/)", p))


def _script_path(t: str) -> bool:
    return ("/" in t or t.lower().endswith(_SCRIPT_EXT)) and not _stdin_path(t)


def _strip_prefix(words: list):
    """-> (words from the real command on, env assignments, xargs?, xargs replace-string)."""
    words = list(words)
    assigns, xargs, xrepl, i = {}, False, None, 0
    while i < len(words):
        w = words[i]
        if re.match(r"[A-Za-z_]\w*=", w):
            k, v = w.split("=", 1)
            assigns[k] = v
            i += 1
            continue
        if w in _KEYWORDS:
            i += 1
            continue
        base = w.rsplit("/", 1)[-1].lower()
        if base not in _PREFIXES:
            break
        argl, i = _PREFIXES[base], i + 1
        xargs = xargs or base == "xargs"
        insert = None
        while i < len(words):
            a = words[i]
            if a == "--":
                i += 1
                break
            if base in ("sudo", "doas", "env") and re.match(r"[A-Za-z_]\w*=", a):
                k, v = a.split("=", 1)
                assigns[k] = v
                i += 1
                continue
            if not a.startswith("-") or a == "-":
                break
            if a.startswith("--"):
                name, eq, val = a.partition("=")
                if not eq and name in _PREFIX_LONG_ARG:
                    i += 1
                    val = words[i] if i < len(words) else ""
                if name == "--split-string":
                    insert = val.split()
                if name in ("--command", "--shell") and base in ("su", "runuser"):
                    insert = ["sh", "-c", val]
                if base == "xargs" and name == "--replace":
                    xrepl = val or "{}"
                i += 1
                continue
            j = 1
            while j < len(a):
                ch = a[j]
                if base == "xargs" and ch == "i":
                    xrepl = a[j + 1:] or "{}"
                    break
                if base == "xargs" and ch in "el":
                    break
                if ch in argl:
                    val = a[j + 1:]
                    if not val:
                        i += 1
                        val = words[i] if i < len(words) else ""
                    if base == "xargs" and ch == "I":
                        xrepl = val
                    if base == "env" and ch == "S":
                        insert = val.split()
                    if base in ("su", "runuser") and ch == "c":
                        insert = ["sh", "-c", val]
                    break
                j += 1
            i += 1
        for _ in range(_PREFIX_OPERANDS.get(base, 0)):
            if i < len(words):
                i += 1
        if insert is not None:
            words[i:i] = insert
    return words[i:], assigns, xargs, xrepl


def _family(cmd: str) -> str | None:
    base = cmd.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    for fam, rx in _FAMILIES:
        if rx.match(base):
            return fam
    return None


def _take(a: str, j: int, args: list, i: int) -> tuple[str, int]:
    """Argument of the option letter at a[j]: the rest of the cluster, else the next word."""
    if a[j + 1:]:
        return a[j + 1:], i
    return (args[i + 1] if i + 1 < len(args) else None), i + 1


def _parse_opts(args: list, take: str, attached: str, code: str, flagset: str = ""):
    """Generic short-option walk. -> (flags, optargs, codes, operands, missing_code)."""
    flags, optargs, codes, i, missing = set(), [], [], 0, False
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a == "-" or not a.startswith("-"):
            break
        if a.startswith("--"):
            i += 1
            continue
        j = 1
        while j < len(a):
            ch = a[j]
            if ch in code:
                v, i = _take(a, j, args, i)
                if v is None:
                    missing = True
                else:
                    codes.append(v)
                break
            if ch in take:
                v, i = _take(a, j, args, i)
                optargs.append((ch, v or ""))
                break
            if ch in attached:
                optargs.append((ch, a[j + 1:]))
                break
            flags.add(ch)
            j += 1
        i += 1
    return flags, optargs, codes, args[i:], missing


def _pwsh_param(p: str) -> str | None:
    p = p.lower()
    for name, short, minlen in (("command", ("c",), 3), ("file", ("f",), 2), ("encodedcommand", ("e", "ec", "en", "enc"), 3),
                                ("noexit", ("noe",), 4), ("executionpolicy", ("ep", "ex"), 3),
                                ("windowstyle", ("w", "win"), 3), ("inputformat", ("if", "inp"), 3),
                                ("outputformat", ("o", "of", "out"), 3), ("configurationname", ("config",), 6),
                                ("workingdirectory", ("wd",), 4), ("settingsfile", ("settings",), 8),
                                ("custompipename", ("custompipe",), 10), ("version", ("v",), 3)):
        if p in short or (len(p) >= minlen and name.startswith(p)):
            return name
    return None


def _interp_verdict(fam: str, args: list, assigns: dict, xargs: bool, xrepl: str | None):
    """-> (malicious, reason, [(code, family)]) for an interpreter whose stdin carries fetched bytes."""
    if fam == "iex":
        return True, "iex", []
    if any(_stdin_path(v) for v in assigns.values()) or "PYTHONINSPECT" in assigns:
        return True, "environment points the interpreter at stdin", []
    if xrepl and any(xrepl in a for a in args):
        return True, "xargs splices the fetched bytes into the command", []
    if fam == "pwsh":
        i = 0
        while i < len(args):
            a = args[i]
            if not a.startswith("-"):
                return (False, None, []) if _script_path(a) else (True, "no script file", [])
            name = _pwsh_param(a.lstrip("-").split(":", 1)[0])
            if name == "noexit":
                return True, "-NoExit reads stdin", []
            if name == "command":
                code = " ".join(args[i + 1:])
                if not code or code == "-":
                    return True, "-Command -", []
                return False, None, [(code, "pwsh")]
            if name == "encodedcommand":
                try:
                    code = __import__("base64").b64decode(args[i + 1]).decode("utf-16-le")
                except Exception:
                    return True, "undecodable -EncodedCommand", []
                return False, None, [(code, "pwsh")]
            if name == "file":
                f = args[i + 1] if i + 1 < len(args) else "-"
                return (False, None, []) if _script_path(f) else (True, "-File from stdin", [])
            if name in ("executionpolicy", "windowstyle", "inputformat", "outputformat", "configurationname",
                        "workingdirectory", "settingsfile", "custompipename", "version"):
                i += 1
            i += 1
        return True, "commands read from stdin", []
    if fam == "shell":
        flags, i, optargs = set(), 0, []
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if a == "-" or a[:1] not in "-+" or len(a) < 2:
                break
            if a.startswith("--"):
                if a in ("--rcfile", "--init-file"):
                    i += 1
                    optargs.append(args[i] if i < len(args) else "")
                i += 1
                continue
            for j in range(1, len(a)):
                if a[j] in "oO":
                    v, i = _take(a, j, args, i)
                    optargs.append(v or "")
                    break
                (flags.add if a[0] == "-" else flags.discard)(a[j])
            i += 1
        ops = args[i:]
        if any(_stdin_path(v) for v in optargs):
            return True, "option argument is stdin", []
        if "c" in flags:
            if not ops:
                return True, "-c with its code from stdin", []
            return False, None, [(ops[0], "shell")]
        if "n" in flags and "i" not in flags:
            return False, None, []
        if "s" in flags:
            return True, "-s reads stdin", []
        if ops and _script_path(ops[0]):
            return False, None, []
        return True, "reads its program from stdin", []
    spec = {"python": ("WX", "", "c"), "perl": ("MmI", "xiCDdVF", "eE"), "ruby": ("rICE", "FixKTW0", "e"),
            "node": ("rC", "", "ep"), "php": ("dczt", "", "rBRE"), "lua": ("l", "", "e")}[fam]
    take, attached, codeflags = spec
    if fam == "python":
        take += "m"
    if fam == "php":
        take += "fFS"
    if fam == "node":   # long options with a separate argument
        norm = []
        it = iter(args)
        for a in it:
            name, eq, val = a.partition("=")
            if name in ("--eval", "--print"):
                norm += ["-e", val if eq else next(it, None) or ""]
            elif name in ("--require", "--import", "--loader", "--experimental-loader", "--env-file",
                          "--conditions", "--title", "--input-type"):
                norm += ["-r", val if eq else next(it, "")]
            elif name == "--interactive":
                norm.append("-i")
            elif name == "--check":
                norm.append("--check")
            else:
                norm.append(a)
        args = norm
    if fam == "python" and any(a.split("=")[0] == "--check-hash-based-pycs" for a in args):
        args = [a for k, a in enumerate(args) if not (k and args[k - 1] == "--check-hash-based-pycs")]
    flags, optargs, codes, ops, missing = _parse_opts(args, take, attached, codeflags)
    if missing:
        return True, "inline-code flag with no code", []
    if any(_stdin_path(v) or re.search(r"/dev/|/proc/|php://stdin", v) and ch in "dcr" for ch, v in optargs):
        return True, "option argument is stdin", []
    if (fam in ("python", "node", "lua") and "i" in flags) or (fam == "php" and "a" in flags):
        return True, "interactive flag reads stdin", []
    out = [(c, fam) for c in codes] + [(v, fam) for ch, v in optargs if fam == "perl" and ch in "Mm"]
    if fam == "python":
        mod = next((v for ch, v in optargs if ch == "m"), None)
        if mod is not None:
            if mod.split(".")[0] in _PY_REPL_MODS or any(_stdin_path(a) for a in ops):
                return True, f"-m {mod} runs stdin", []
            return False, None, out
    if fam == "php":
        f = next((v for ch, v in optargs if ch in "fF"), None)
        if f is not None:
            return (False, None, out) if _script_path(f) else (True, "-f from stdin", [])
    if codes:
        return False, None, out
    if ops and _script_path(ops[0]):
        return False, None, out
    return True, "reads its program from stdin", []


def _inline_exec(code: str, fam: str, depth: int, budget: list, sub: list) -> None:
    """Appends to `sub` (caller-owned) the reasons for which inline code EXECUTES (rather than reads)
    the stdin it is handed."""
    if fam == "shell":
        _pipe_exec(code, depth + 1, fed_all=True, budget=budget, hits=sub)
        return
    if "$(" in code or "`" in code:   # the shell substitutes (stdin) into the program text first
        sub.append("inline code built from a substitution")
        return
    _charge(budget, len(code))
    bare = _STR_LIT.sub('""', code)   # a primitive's NAME inside a string literal is data
    if fam == "pwsh" and (_PWSH_PRIM.search(bare) or _PWSH_PRIM.search(code)):
        sub.append("inline code executes stdin")
    elif _EXEC_PRIM.search(bare) or _STDIN_INCLUDE.search(code):
        sub.append("inline code executes stdin")


_SUBST_FETCH = re.compile(rf"(?:\$\(|`|<\()[^`()\n]{{0,200}}?(?:\b{_FETCH}\b|{_DECODE})", re.I)


def _charge(budget: list, cost: int) -> None:
    budget[0] -= cost
    if budget[0] < 0:
        raise _LexBudget()
    _dl_tick("shell lexer", cost)


def _pipe_exec(text: str, depth: int = 0, fed_all: bool = False, budget: list | None = None,
               hits: list | None = None) -> list[str]:
    """Structural stdin-exec check (see the rule above). `fed_all`: text is inline shell code whose
    own stdin carries fetched bytes, so every top-level command is fed. Findings are appended to the
    caller-owned `hits` as they are made, so a _LexBudget (depth cap or the shared step budget) or a
    deadline raised later keeps them (callers go through _git_signals_ex). Returns `hits`."""
    if hits is None:
        hits = []
    if budget is None:
        budget = [_LEX_STEPS_PER_BYTE * len(text) + 4096]
    if not fed_all and "|" not in text and "<<" not in text and not (
            ("$(" in text or "`" in text) and (_FETCH_RX.search(text) or _DECODE_RX.search(text))):
        return hits   # unfed text matters only through a pipe, a heredoc or a fetch run as a command
    if depth > _LEX_MAX_DEPTH:
        raise _LexBudget()
    _charge(budget, 3 * len(text) + 16)   # the pair pass + the lexer are each one linear walk
    out, subs = hits, []
    P = _Pairs(text)
    taint = "fetch" if fed_all else None
    stack, prev, nfed = [], None, 0   # fed flags of open ( { while... groups; nfed = how many are True
    for start, end, words, _redirs, term, bodies in _sh_commands(P, subs):
        words = list(words)
        fed = (fed_all and not stack and prev in (None, "\n", ";", "&&", "||", "&")) or prev == "|" or nfed > 0
        if words or bodies:
            if words and words[0] in _CLOSE_KW and stack:
                nfed -= stack.pop()
                words = words[1:]
            if words and (words[0] == "{" or words[0] in _OPEN_KW):
                stack.append(fed)
                nfed += fed
                words = words[1:]
            raw = text[start:end]
            if _FETCH_RX.search(raw):
                taint = taint or "fetch"
            elif _DECODE_RX.search(raw):
                taint = taint or "decode"
            _judge(text, words, bodies, fed, taint, depth, budget, out)
        if term == "(":
            stack.append(fed)
            nfed += fed
        elif term == ")" and stack:
            nfed -= stack.pop()
        if term == "\n" and not words and prev in ("|", "&&", "||"):
            continue   # a line ending in | && || continues on the next
        if term == "\n" and not nfed and not fed_all:
            taint = None
        prev = term
    for sub in dict.fromkeys(subs):   # unfed: identical text, identical answer
        _pipe_exec(sub, depth + 1, budget=budget, hits=out)
    return out


def _judge(text: str, words: list, bodies: list, fed: bool, taint, depth: int, budget: list, out: list) -> None:
    """One simple command of _pipe_exec; findings go straight into the caller-owned `out`."""
    if words and (words[0][:2] == "$(" or words[0][:1] == "`"):
        if _FETCH_RX.search(words[0]) or _DECODE_RX.search(words[0]):
            out.append("fetch substituted into a shell/interpreter")   # its output runs as a command
    if (fed and taint) or bodies:
        cmd, assigns, xargs, xrepl = _strip_prefix(words)
        fam = _family(cmd[0]) if cmd else None
    else:
        cmd = fam = None
    name = "fetch piped into a shell/interpreter" if taint != "decode" else "decode piped into exec"
    if cmd and fed and taint:
        if fam:
            mal, _why, codes = _interp_verdict(fam, cmd[1:], assigns, xargs, xrepl)
            if mal:
                out.append(name)
            for code, cfam in codes:
                sub: list = []
                try:
                    _inline_exec(code, cfam, depth, budget, sub)
                finally:   # a budget/deadline raise mid-way still reports what the inline code did
                    if sub:
                        out.append(name)
        elif cmd[0] in ("eval", ".", "source") or cmd[0].startswith("$"):
            if cmd[0] == "eval" or len(cmd) < 2 or _stdin_path(cmd[1]) or cmd[0].startswith("$"):
                out.append(name)
    for w in words:   # a quoted multi-word argument (sh -c "...", ssh h "...", system("...")) is shell text too
        if ("|" in w or "<<" in w) and re.search(r"[\s|;&]", w) and w.strip() != text.strip() and w[:2] != "$(" and w[:1] != "`":   # substitutions: analysed as subs
            _pipe_exec(w, depth + 1, budget=budget, hits=out)
    for quoted, body in bodies:
        _charge(budget, len(body))
        if fam == "shell":
            if _SUBST_FETCH.search(body):   # sh runs the substitution's output as commands
                out.append("fetch substituted into a shell/interpreter")
            _pipe_exec(body, depth + 1, budget=budget, hits=out)
        else:
            if fam and not quoted and _SUBST_FETCH.search(body):   # expanded into the program text
                out.append("fetch substituted into a shell/interpreter")
            for line in body.split("\n"):   # not shell: judged line by line
                if "|" in line or "$(" in line or "`" in line:
                    _pipe_exec(line, depth + 1, budget=budget, hits=out)


def _git_signals_ex(text: str, cap: int = _REGEX_TEXT_MAX) -> tuple[list[str], str | None]:
    """-> (signal names, note). The regex layer always runs and its result is kept; the structural
    lexer only adds. Text past `cap` (64 KiB), a line past 4 KiB, a lexer that runs out of
    budget/depth, meets text past _LEX_MAX_BYTES, or fails in any way leaves a note (callers floor
    the file at SUSPICIOUS). Both layers append into lists owned HERE, so a lexer budget raise or a
    deadline keeps every hit already made; on a deadline the partial result is returned and the
    public entry floors the verdict at UNCHECKED."""
    text = text.replace("\\\n", " ")
    out, hits, notes = [], [], []
    if len(text) > cap:
        notes.append(f"content longer than {cap // 1024} KiB; only the first {cap // 1024} KiB scanned")
        text = text[:cap]
    try:
        try:
            n2 = _regex_layer(text, out)
            if n2:
                notes.append(n2)
        except _DeadlineHit:
            raise
        except Exception as e:   # never lose the rest of the scan to one text
            notes.append(f"content regexes failed ({type(e).__name__})")
        lex = text[:_LEX_MAX_BYTES]
        lex_note = None
        if len(text) > _LEX_MAX_BYTES:
            lex_note = f"{_LEX_NOTE} (only the first {_LEX_MAX_BYTES // 1024} KiB lexed)"
        try:
            _pipe_exec(lex, hits=hits)
        except _LexBudget:
            lex_note = _LEX_NOTE
        except _DeadlineHit:
            raise
        except Exception as e:   # incl. RecursionError on hostile text
            lex_note = f"{_LEX_NOTE} ({type(e).__name__})"
        if lex_note:
            notes.append(lex_note)
    except _DeadlineHit:
        pass   # partial; _dl_* recorded where, the public entry floors the verdict
    for n2 in hits:
        if n2 not in out:
            out.append(n2)
    return out, "; ".join(dict.fromkeys(notes)) or None


def _git_signals(text: str, _depth: int = 0) -> list[str]:
    return _git_signals_ex(text)[0]


_WS = " \t\n\r"   # git's config whitespace: \v and \f are ordinary (or invalid) characters


def _parse_git_config(text: str):
    """Char-level mirror of git's config.c (get_next_char / get_value / parse_value /
    get_extended_base_var). Lines end at \\n only (a CR before it is dropped); a comment ends at the
    newline even after a backslash; `\\`+newline continues a VALUE only. Section and key names are
    lowercased; `[a.b]` is the legacy subsection form. Returns (entries, error|None) with entries
    [(section, subsection|None, key, value)] read before any error."""
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\x00" in text:
        return [], "NUL byte in config (git truncates or rejects it)"
    text = text.replace("\r\n", "\n")
    n, i = len(text), 0
    entries: list[tuple[str, str | None, str, str]] = []
    sec, sub = "", None

    def line_no() -> int:
        return text.count("\n", 0, i) + 1

    steps = 0
    while i < n:
        if len(entries) >= _MAX_GIT_ENTRIES:
            return entries, f"more than {_MAX_GIT_ENTRIES} entries (rest not read)"
        steps += 1
        if not steps & 1023:
            _dl_tick("git config parse", 64)
        c = text[i]
        if c in _WS:
            i += 1
        elif c in "#;":
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif c == "[":
            i += 1
            j = i
            while j < n and (text[j].isascii() and (text[j].isalnum() or text[j] in "-.")):
                j += 1
            name, i = text[i:j].lower(), j
            sub = None
            if i < n and text[i] in " \t":
                while i < n and text[i] in " \t":
                    i += 1
                if i >= n or text[i] != '"':
                    return entries, f"bad section header at line {line_no()}"
                i += 1
                buf = []
                while True:
                    if i >= n or text[i] == "\n":
                        return entries, f"unterminated subsection at line {line_no()}"
                    ch = text[i]
                    i += 1
                    if ch == '"':
                        break
                    if ch == "\\":
                        if i >= n or text[i] == "\n":
                            return entries, f"bad subsection escape at line {line_no()}"
                        ch = text[i]
                        i += 1
                    buf.append(ch)
                sub = "".join(buf)
            if i >= n or text[i] != "]" or not name:
                return entries, f"bad section header at line {line_no()}"
            i += 1
            sec = name
            if sub is None and "." in sec:
                sec, sub = sec.split(".", 1)
        elif c.isascii() and c.isalpha():
            j = i
            while j < n and text[j].isascii() and (text[j].isalnum() or text[j] == "-"):
                j += 1
            key, i = text[i:j].lower(), j
            while i < n and text[i] in " \t":
                i += 1
            if not sec:
                return entries, f"key outside a section at line {line_no()}"
            if i >= n or text[i] == "\n":
                entries.append((sec, sub, key, "true"))
                continue
            if text[i] != "=":
                return entries, f"bad key at line {line_no()}"
            i += 1
            buf, space, quote, comment = [], 0, False, False
            while True:
                if i >= n:
                    break
                ch = text[i]
                i += 1
                if ch == "\n":
                    if quote:
                        return entries, f"unterminated quote at line {line_no() - 1}"
                    break
                if comment:
                    continue
                if ch in _WS and not quote:
                    if buf:
                        space += 1
                    continue
                if not quote and ch in "#;":
                    comment = True
                    continue
                if space:
                    buf.append(" " * space)
                    space = 0
                if ch == "\\":
                    if i >= n:
                        break
                    e = text[i]
                    i += 1
                    if e == "\n":
                        continue
                    if e not in 'tbn\\"':
                        return entries, f"bad escape at line {line_no()}"
                    ch = {"t": "\t", "b": "\b", "n": "\n"}.get(e, e)
                elif ch == '"':
                    quote = not quote
                    continue
                buf.append(ch)
            entries.append((sec, sub, key, "".join(buf)))
        else:
            return entries, f"unparseable config at line {line_no()}"
    return entries, None


def _key_id(sec: str, sub: str | None, key: str) -> str:
    return f"{sec}.{key}" if sub is None else f"{sec}.{sub}.{key}"


def _exec_pattern(sec: str, sub: str | None, key: str) -> str | None:
    if sub is None:
        for k in (f"{sec}.{key}", f"{sec}.*"):
            if k in GIT_EXEC_KEYS:
                return k
        return None
    for k in (f"{sec}.{sub.lower()}.{key}", f"{sec}.*.{key}"):
        if k in GIT_EXEC_KEYS:
            return k
    return None


def _inside(path: str, roots) -> bool:
    return any(path == r or path.startswith(r + os.sep) for r in roots)


def _pre_commit_ok(lines: list[str], roots) -> bool:
    if len(lines) < 6 or tuple(lines[:2]) != _PC_HEAD or not re.fullmatch(r"# ID: [0-9a-f]{32}", lines[2]):
        return False
    try:
        a, b = lines.index("# start templated"), lines.index("# end templated")
    except ValueError:
        return False
    if lines[3:a] != [""] or tuple(lines[b + 1:]) != _PC_TAIL:
        return False
    block = lines[a + 1:b]
    if len(block) != 2 or not block[0].startswith("INSTALL_PYTHON="):
        return False
    py = block[0][len("INSTALL_PYTHON="):].strip("'")
    if not py.startswith("/") or re.search(r"[\s;&|`$<>()\"\\]", py) or _inside(os.path.realpath(py), roots):
        return False
    return re.fullmatch(r"ARGS=\(hook-impl(?: --[\w.=/-]+)*\)", block[1]) is not None


def _manager_label(text: str, name: str, roots) -> str | None:
    """Name of the hook manager whose generated file this LOOKS like. Informational only: a manager
    match never makes a hook CLEAN (pre_commit/__main__.py in the worktree hijacks `-mpre_commit`)."""
    if len(text) > 16 * 1024:
        return None
    lines = [ln.rstrip() for ln in text.replace("\r\n", "\n").split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    body = "\n".join(lines)
    if _pre_commit_ok(lines, roots):
        return "pre-commit framework hook"
    if _HUSKY_STUB.match(body + "\n"):
        return "husky stub"
    if name == "h" and lines and all(any(rx.fullmatch(ln.strip()) for rx in _HUSKY_H_LINES) for ln in lines):
        return "husky helper"
    if len(lines) == 3 and lines[0] == "#!/bin/sh" and _LFS_L2.fullmatch(lines[1]) and _LFS_L3.fullmatch(lines[2]):
        return "git-lfs hook"
    if (len(lines) >= 8 and lines[0] == "#!/bin/sh" and any(ln.strip() == "call_lefthook()" for ln in lines)
            and _LH_CALL.fullmatch(lines[-1].strip())):
        for ln in lines[1:-1]:
            s = ln.strip()
            if not s or _LH_STRUCT.fullmatch(s):
                continue
            if "lefthook" in s.lower() and not _BAD_SHELL.search(s) and "curl" not in s and "wget" not in s:
                continue
            if re.fullmatch(r'(?:dir|osArch|cpuArch)=\$\((?:git rev-parse --show-toplevel|uname.*|uname -m.*)\)"?', s) \
                    or s.startswith(("dir=", "osArch=", "cpuArch=")) and not re.search(r"[;`&]|>|\|\s*(?!tr |sed )", s):
                continue
            return None
        return "lefthook hook"
    return None


class _GitScan:
    def __init__(self, res: ArtifactResult, roots: list[str], default_hooks: str, wt_root: str):
        self.res, self.roots, self.includes = res, roots, 0
        self.default_hooks, self.wt_root = default_hooks, wt_root
        self.hook_dirs: list[str] = []
        self.external_hook_dirs: list[str] = []
        self.analysed = self.unanalysed = 0

    def config(self, path: str, chain: tuple, depth: int = 0) -> None:
        res = self.res
        rp = os.path.realpath(path)
        if rp in chain:
            res.raise_to(UNCHECKED, f"include cycle at {path}")
            return
        if depth > _MAX_GIT_INCLUDE_DEPTH:
            res.raise_to(UNCHECKED, f"include depth over {_MAX_GIT_INCLUDE_DEPTH} at {path}")
            return
        try:
            if not os.path.lexists(path):
                return
            st = os.stat(path)
            if not stat.S_ISREG(st.st_mode):
                res.raise_to(UNCHECKED, f"{path} is not a regular file")
                return
            with _open_regular(path) as f:
                raw = f.read(MAX_GIT_CONFIG_BYTES + 1)
        except OSError as e:
            res.raise_to(UNCHECKED, f"{path} unreadable ({type(e).__name__})")
            return
        if len(raw) > MAX_GIT_CONFIG_BYTES:
            res.raise_to(UNCHECKED, f"{path} exceeds {MAX_GIT_CONFIG_BYTES} bytes")
            return
        base = os.path.dirname(rp)
        entries, err = _parse_git_config(raw.decode("utf-8", errors="replace"))
        if err:
            res.raise_to(UNCHECKED, f"{os.path.basename(path)}: {err} (git itself would refuse it)")
        for sec, sub, key, val in entries:
            _dl_tick("git config entries", 16)
            kid = _key_id(sec, sub, key)
            label = f"{os.path.basename(path)}: {kid}"
            if "ext::" in val or (sub and "ext::" in sub):
                res.raise_to(MALICIOUS, f"{label} uses the ext:: transport (runs a command)")
                continue
            if key == "url" and val.startswith("-") and sec in ("remote", "submodule"):
                res.raise_to(MALICIOUS, f"{label} starts with '-' (option injection)")
                continue
            if f"{sec}.{key}" in GIT_INCLUDE_KEYS or (sec == "includeif" and key == "path"):
                self.include(val, base, chain + (rp,), depth, label)
                continue
            pat = _exec_pattern(sec, sub, key)
            if pat is not None:
                self.exec_key(sec, sub, key, kid, pat, val, label)

    @staticmethod
    def _allowed(key, kid, pat, val) -> bool:
        """A command-valued key whose value is on the allowlist (core.hooksPath is handled apart)."""
        return ((pat in ("alias.*", "submodule.*.update") and not val.startswith("!"))
                or (pat == "pager.*" and val.lower() in _GIT_BOOLS)
                or (kid == "core.fsmonitor" and val.lower() in _GIT_BOOLS)
                or (key == "smtpserver" and not val.startswith("/"))
                or val == ""
                or val in GIT_ALLOWED_VALUES.get(kid, ())
                or (pat in ("credential.helper", "credential.*.helper") and bool(_CRED_NAMED.match(val))
                    and not val.startswith(("/", "!"))))

    def exec_key(self, sec, sub, key, kid, pat, val, label) -> None:
        res = self.res
        allowed = kid != "core.hookspath" and self._allowed(key, kid, pat, val)
        if val in GIT_ALLOWED_VALUES.get(kid, ()) or val.lower() in _GIT_BOOLS:
            sig, note = [], None   # an exact allowlisted value or a boolean: nothing to analyse
        elif allowed:
            # allowlisted values never use an analysis slot (padding them must not push a payload past the
            # cap); they are still read for signals, which only ever raises the verdict
            sig, note = _git_signals_ex(val)
        elif self.analysed < _MAX_GIT_EXEC_ANALYSED:
            self.analysed += 1
            sig, note = _git_signals_ex(val)
        else:
            self.unanalysed += 1   # the allowlist checks below still run on it
            sig, note = [], None
        if sig:
            res.raise_to(MALICIOUS, f"{label} = {val[:80]!r}: {', '.join(sig)}")
            return
        if note:
            res.raise_to(SUSPICIOUS, f"{label}: {note}")
        if kid == "core.hookspath" and val:
            # Whatever the value, hooks in that directory run: always scan it when it is in the repo.
            hv = os.path.expanduser(val)   # git_config_pathname expands ~ and ~user
            hp = os.path.realpath(hv if os.path.isabs(hv) else os.path.join(self.wt_root, hv))
            if hp == self.default_hooks:
                return   # the default location, spelled out
            if hp not in self.hook_dirs and hp not in self.external_hook_dirs \
                    and len(self.hook_dirs) + len(self.external_hook_dirs) >= _MAX_GIT_HOOKSPATHS:
                res.raise_to(UNCHECKED, f"{label} = {val[:80]!r}: more than {_MAX_GIT_HOOKSPATHS} distinct "
                                        f"core.hooksPath directories; this one is not read")
                return
            if _inside(hp, self.roots):
                self.hook_dirs.append(hp)
            else:
                # outside the repo (e.g. `.githooks` symlinked away): suspicious whatever the spelling,
                # and still read (never executed) for content signals
                self.external_hook_dirs.append(hp)
                res.raise_to(SUSPICIOUS, f"{label} = {val[:80]!r} resolves outside the repo ({hp})")
                return
            if val in GIT_ALLOWED_VALUES["core.hookspath"]:
                return
        elif allowed:
            return
        res.raise_to(SUSPICIOUS, f"{label} = {val[:80]!r} runs a command or redirects hooks")

    def include(self, val, base, chain, depth, label) -> None:
        res = self.res
        self.includes += 1
        if self.includes > _MAX_GIT_INCLUDES:
            res.raise_to(UNCHECKED, f"more than {_MAX_GIT_INCLUDES} config includes")
            return
        target = os.path.expanduser(val)
        target = os.path.realpath(target if os.path.isabs(target) else os.path.join(base, target))
        if not _inside(target, self.roots):
            res.raise_to(SUSPICIOUS, f"{label} = {val[:80]!r} includes a file outside the repo")
            return
        self.config(target, chain, depth + 1)

    def hook_file(self, path: str, name: str) -> None:
        res = self.res
        sourced = os.path.basename(path) in _SOURCED_HOOK_FILES
        try:
            lst = os.lstat(path)
        except OSError:
            res.raise_to(UNCHECKED, f"hook {name} unreadable")
            return
        if stat.S_ISLNK(lst.st_mode):
            res.raise_to(SUSPICIOUS, f"hook {name} is a symlink (not followed)")
            return
        if not stat.S_ISREG(lst.st_mode):
            if os.access(path, os.X_OK):
                res.raise_to(UNCHECKED, f"hook {name} is not a regular file (not read)")
            return
        executable = os.access(path, os.X_OK)
        if not executable and not sourced:
            return   # git does not run it
        try:
            with _open_regular(path) as f:
                raw = f.read(MAX_GIT_HOOK_BYTES + 1)
        except OSError:
            res.raise_to(UNCHECKED, f"hook {name} unreadable")
            return
        big = len(raw) > MAX_GIT_HOOK_BYTES
        text = raw[:MAX_GIT_HOOK_BYTES].decode("utf-8", errors="replace")
        sig, note = _git_signals_ex(text)
        if sig:
            res.raise_to(MALICIOUS, f"hook {name}: {', '.join(sig)}")
            return
        if note:
            res.raise_to(SUSPICIOUS, f"hook {name}: {note}")
        what = "sourced hook helper" if sourced and not executable else "executable hook"
        if big:
            res.raise_to(SUSPICIOUS, f"{what} {name} larger than {MAX_GIT_HOOK_BYTES} bytes (read in part)")
            return
        label = _manager_label(text, os.path.basename(path), self.roots)
        # Never CLEAN: no generated shape is trustworthy (a repo file can hijack what it execs).
        res.raise_to(SUSPICIOUS, f"{what} {name}: " + (f"looks like a {label} — review" if label
                                                          else "not a recognised hook-manager file"))

    def hooks(self, hdir: str, tag: str, custom: bool = False, external: bool = False) -> None:
        if not external and os.path.islink(hdir) and not _inside(os.path.realpath(hdir), self.roots):
            self.res.raise_to(SUSPICIOUS, f"{tag} is a symlink leaving the repo (not followed)")
            return
        try:
            names = sorted(e for e in os.listdir(hdir) if e in GIT_HOOK_NAMES or e in _SOURCED_HOOK_FILES)
        except OSError:
            # Unlistable (e.g. mode 0311: exec without read) does not stop git running a hook by name.
            names = sorted(e for e in GIT_HOOK_NAMES | _SOURCED_HOOK_FILES
                           if os.path.lexists(os.path.join(hdir, e)))
        if len(names) > MAX_GIT_HOOKS:
            self.res.raise_to(UNCHECKED, f"{tag}: more than {MAX_GIT_HOOKS} hook files, rest not read")
            names = names[:MAX_GIT_HOOKS]
        for n in names:
            _dl_check("git hooks")
            self.hook_file(os.path.join(hdir, n), f"{tag}/{n}")
        # husky runs `.husky/<hook>` through its `_/` stubs: those user scripts are what really execute.
        if custom and os.path.basename(hdir) == "_" and os.path.basename(os.path.dirname(hdir)) == ".husky":
            self.siblings(os.path.dirname(hdir), tag)

    def siblings(self, d: str, tag: str) -> None:
        try:
            names = sorted(e for e in os.listdir(d) if e in GIT_HOOK_NAMES)
        except OSError:
            return
        if len(names) > _MAX_GIT_SIBLINGS:
            self.res.raise_to(UNCHECKED, f"{tag}: more than {_MAX_GIT_SIBLINGS} sibling hook scripts, rest not read")
            names = names[:_MAX_GIT_SIBLINGS]
        for n in names:
            _dl_check("git hook scripts")
            p = os.path.join(d, n)
            try:
                if not stat.S_ISREG(os.lstat(p).st_mode):
                    continue
                with _open_regular(p) as f:
                    text = f.read(MAX_GIT_HOOK_BYTES).decode("utf-8", errors="replace")
            except OSError:
                continue
            sig, note = _git_signals_ex(text)
            if sig:
                self.res.raise_to(MALICIOUS, f"{os.path.basename(d)}/{n} (run by the hook stubs): {', '.join(sig)}")
            elif note:
                self.res.raise_to(SUSPICIOUS, f"{os.path.basename(d)}/{n} (run by the hook stubs): {note}")


def _is_gitdir(d: str) -> bool:
    """git's is_git_directory, loosened: HEAD may be a (dangling) symlink; refs/objects/config any one."""
    return os.path.lexists(os.path.join(d, "HEAD")) and (
        os.path.isfile(os.path.join(d, "config")) or os.path.isdir(os.path.join(d, "objects"))
        or os.path.isdir(os.path.join(d, "refs")))


def _gitdir_without_head(d: str) -> bool:
    """No HEAD, but it carries config/objects/refs: not a repo to git, yet never read as 'no repo'."""
    return not os.path.lexists(os.path.join(d, "HEAD")) and (
        os.path.isfile(os.path.join(d, "config")) or os.path.isdir(os.path.join(d, "objects"))
        or os.path.isdir(os.path.join(d, "refs")))


_MAX_GIT_POINTER_BYTES = 4096


def _git_pointer(path: str, what: str, res: ArtifactResult, inner_space: bool = False) -> str | None:
    """Read a git pointer file (`commondir`, a `.git` file) the way git does: the whole file, only
    trailing \\n and \\r stripped, nothing else. A \\r anywhere (git versions differ), a NUL (git
    truncates there), any other whitespace or control character (an inner space only where
    `inner_space`: worktree paths may hold one), non-UTF-8, or an oversize file is UNCHECKED with a
    reason (returns None): a decoy dir named without the odd byte must never be what we read."""
    try:
        with _open_regular(path) as fh:
            raw = fh.read(_MAX_GIT_POINTER_BYTES + 1)
    except OSError:
        res.raise_to(UNCHECKED, f"{what} {path} unreadable")
        return None
    if len(raw) > _MAX_GIT_POINTER_BYTES:
        res.raise_to(UNCHECKED, f"{what} {path} larger than {_MAX_GIT_POINTER_BYTES} bytes (not read)")
        return None
    if not raw:
        res.raise_to(UNCHECKED, f"{what} {path} is empty (git refuses it)")
        return None
    text = raw.decode("utf-8", errors="replace")
    body = text.rstrip("\n\r")
    odd = any((c.isspace() and (c != " " or not inner_space)) or ord(c) < 0x20 or c in "\x7f\ufffd"
              for c in body)
    if odd or "\r" in text or body != body.strip(" "):
        res.raise_to(UNCHECKED, f"{what} {path} holds whitespace/control bytes {body!r} "
                                f"(git uses them verbatim; not resolved)")
        return None
    return body


def _common_dir(gd: str, res: ArtifactResult) -> str | None:
    """Follow `commondir` exactly once, as git does (get_common_dir_noenv), to the real git dir."""
    common = gd
    f = os.path.join(gd, "commondir")
    if os.path.lexists(f):
        rel = _git_pointer(f, "commondir", res)
        if rel is None:
            return None
        common = os.path.realpath(os.path.join(gd, rel))   # "" -> the git dir itself, like git
    has = (os.path.isfile(os.path.join(common, "config")) or os.path.isdir(os.path.join(common, "objects"))
           or os.path.isdir(os.path.join(common, "refs")))
    return common if has else None


def _find_gitdir(repo: str, root: str, res: ArtifactResult):
    """-> (gitdir, common, is_worktree_root) or None. A `gitdir:` file is followed through
    `commondir` wherever it points, provided the target really is a git dir (UNCHECKED otherwise)."""
    dotgit = os.path.join(repo, ".git")
    if os.path.islink(dotgit):
        t = os.path.realpath(dotgit)
        if not _inside(t, [root]):
            res.raise_to(UNCHECKED, ".git is a symlink leaving the scan root")
            return None
        gd = t
    elif os.path.isdir(dotgit):
        gd = os.path.realpath(dotgit)
    elif os.path.isfile(dotgit):
        body = _git_pointer(dotgit, ".git file", res, inner_space=True)
        if body is None:
            return None
        if not body.startswith("gitdir: ") or len(body) <= 8:   # git: exactly "gitdir: <path>"
            res.raise_to(UNCHECKED, ".git file is not a gitdir: pointer")
            return None
        gd = os.path.realpath(os.path.join(repo, body[8:]))
        if not os.path.lexists(os.path.join(gd, "HEAD")):
            res.raise_to(UNCHECKED, f".git file points at {gd}, which is not a git dir")
            return None
    elif os.path.lexists(os.path.join(repo, "HEAD")) and (
            os.path.isfile(os.path.join(repo, "commondir")) or _is_gitdir(repo)):
        common = _common_dir(root, res)   # a git dir scanned directly may still point at a common dir
        if common is None:
            res.raise_to(UNCHECKED, f"git dir {root} has no resolvable config (commondir not a git dir)")
            return None
        if common != root:
            res.reasons.append(f"git dir resolves to common dir {common}")
        return root, common, False
    else:
        if _gitdir_without_head(repo) and os.path.isdir(os.path.join(repo, "objects")) \
                and os.path.isdir(os.path.join(repo, "refs")):
            res.raise_to(UNCHECKED, "looks like a bare git dir but HEAD is missing")
        return None
    if not os.path.lexists(os.path.join(gd, "HEAD")):
        if _gitdir_without_head(gd):
            res.raise_to(UNCHECKED, f"{gd} has config/objects/refs but no HEAD (git would not use it; not read)")
        return None
    common = _common_dir(gd, res)
    if common is None:
        res.raise_to(UNCHECKED, f"git dir {gd} has no resolvable config (commondir missing or not a git dir)")
        return None
    if gd != common or not _inside(gd, [root]):
        res.reasons.append(f".git resolves to {gd} (common dir {common})")
    return gd, common, True


def scan_git_dir(repo: str, *, deadline: float | None = None) -> ArtifactResult:
    """Scan a worktree root, a .git dir or a repo whose .git is a `gitdir:` file (worktrees and
    submodules are followed through `commondir`). Nothing is executed. Never raises. `deadline`:
    see _Scope (the guard runs this before every git command with ~0.15 s)."""
    repo = os.fspath(repo)
    res = ArtifactResult(path=repo, kind="git")
    with _Scope(deadline) as dsc:
        try:
            _scan_git_dir(repo, res)
        except Exception as e:   # noqa: BLE001 — keep what was found
            res.error = f"{type(e).__name__}: {e}"
            res.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
        dsc.floor(res)
    return res


def _scan_git_dir(repo: str, res: ArtifactResult) -> None:
    try:
        _dl_check("not started")
        root = os.path.realpath(repo)
        found = _find_gitdir(root, root, res)
        if found is None:
            return
        gitdir, common, is_wt = found
        res.path = gitdir
        roots = list(dict.fromkeys([gitdir, common] + ([root] if is_wt else [])))
        sc = _GitScan(res, roots, os.path.realpath(os.path.join(common, "hooks")), root if is_wt else common)
        # Default hooks first: a cheap, high-signal read that a huge config must not starve of the deadline.
        sc.hooks(os.path.join(common, "hooks"), "hooks")
        for cfg in dict.fromkeys([os.path.join(common, "config"), os.path.join(gitdir, "config"),
                                  os.path.join(gitdir, "config.worktree")]):
            sc.config(cfg, ())
        if is_wt:
            sc.config(os.path.join(root, ".gitmodules"), ())
        if sc.unanalysed:
            res.raise_to(UNCHECKED, f"{sc.unanalysed} command-valued config entries past the first "
                                    f"{_MAX_GIT_EXEC_ANALYSED} were not content-analysed", pin=True)
        for hd in dict.fromkeys(sc.hook_dirs):
            sc.hooks(hd, os.path.relpath(hd, root), custom=True)
        for hd in dict.fromkeys(sc.external_hook_dirs):
            sc.hooks(hd, f"hooksPath {hd}", custom=True, external=True)
    except _DeadlineHit:
        pass   # partial: every finding so far is in res; scan_git_dir floors it
    except Exception as e:   # a scanner bug must not read as clean
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(UNCHECKED, f"git scan failed ({res.error})")


def _git_tree_hook(dirpath: str, dirnames: list, filenames: list) -> list:
    if os.path.lexists(os.path.join(dirpath, ".git")):
        r = scan_git_dir(dirpath)
        if r.verdict != CLEAN or r.reasons:
            return [r]
    return []


# --- packages, native binaries, install provenance ---------------------------------------
# Python runs more than setup.py at install: build backends (in-tree via backend-path), modules
# those import, `.pth` lines that start with `import` (every interpreter start once installed) and
# sitecustomize / usercustomize. Everything is read statically: ast.parse only, never import/exec/
# build, never extract to disk. Archives are read member by member through tarfile/zipfile in memory.
MAX_PACKAGE_MEMBERS = 2000
MAX_PACKAGE_FILE_BYTES = 1024 * 1024            # per scanned file; larger is UNCHECKED
MAX_PACKAGE_READ_BYTES = 64 * 1024 * 1024       # total bytes read from scanned members
MAX_PACKAGE_DECOMPRESSED = MAX_FILE_BYTES       # tar stream output cap (gzip/bz2/xz bombs)
_MAX_AST_NODES = 300_000
_MAX_BACKEND_FILES = 300                        # backend-path files + followed modules + opened files
_MAX_DIR_ENTRIES = 5000
_MAX_FOLLOW_IMPORTS = 2000      # per module; past it -> UNCHECKED, never a silent cut
_MAX_FOLLOW_OPENS = 2000
_MAX_FOLLOW_SYSPATHS = 16
_MAX_PENDING = 200_000
_CUSTOMIZE = frozenset({"sitecustomize.py", "usercustomize.py"})

_NET_PREFIXES = ("urllib", "urllib2", "urllib3", "http.client", "httplib", "socket", "requests", "httpx",
                 "aiohttp", "ftplib", "telnetlib", "xmlrpc.client", "pycurl", "websocket", "websockets")
_NET_BENIGN = frozenset({"socket.gethostname", "socket.getfqdn", "socket.gethostbyname",
                         "urllib.request.parse_http_list", "urllib.request.parse_keqv_list",
                         "urllib.request.pathname2url", "urllib.request.url2pathname", "urllib.request.getproxies",
                         "urllib.request.proxy_bypass"})   # all of urllib.parse is benign too (is_net)
_DECODE_ATTRS = frozenset({"b64decode", "b32decode", "b16decode", "a85decode", "b85decode", "urlsafe_b64decode",
                           "decodebytes", "a2b_base64", "a2b_hex", "a2b_uu", "a2b_qp", "unhexlify", "decompress",
                           "decompressobj", "fromhex"})
_DECODE_EXACT = frozenset({"codecs.decode", "marshal.loads", "marshal.load", "base64.decode"})
_DECODE_CODECS = frozenset({"base64", "base_64", "hex", "hex_codec", "rot13", "rot_13", "zlib", "zip", "bz2", "uu"})
_EXEC_CODE = frozenset({"exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile"})
_SINK_EXACT = frozenset({"exec", "eval", "compile", "os.system", "os.popen", "commands.getoutput",
                         "commands.getstatusoutput", "pty.spawn", "runpy.run_path", "runpy._run_code",
                         "pickle.loads", "pickle.load", "cPickle.loads", "_pickle.loads", "dill.loads",
                         "cloudpickle.loads", "builtins.<dynamic>",
                         "builtins.exec", "builtins.eval", "builtins.compile",
                         "os.<dynamic>", "subprocess.<dynamic>"})
_SINK_PREFIX = ("subprocess.", "os.exec", "os.spawn", "os.posix_spawn")
_SHELLISH = ("os.system", "os.popen", "commands.", "pty.spawn", "subprocess.", "os.exec", "os.spawn", "os.posix_spawn")
_BUILTINS = frozenset({"builtins", "__builtins__"})
# `from M import *` binds M's public names. Stdlib modules are read through importlib (trusted,
# never a fixture); third-party clients have a static list.
_STAR_STDLIB = frozenset({"urllib.request", "socket", "http.client", "base64", "zlib", "binascii", "codecs",
                          "marshal", "bz2", "lzma", "gzip", "os", "subprocess", "builtins", "pickle", "ftplib",
                          "telnetlib", "xmlrpc.client", "runpy", "pty", "commands"})
_STAR_STATIC = {m: ("get", "post", "put", "delete", "head", "patch", "request", "Session", "session", "urlopen")
                for m in ("requests", "httpx", "urllib3", "aiohttp")}
_FETCH_CMD = re.compile(r"(?:^|[\s;&|(`])(?:/\S*/)?(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)(?=\s|$)", re.I)
_star_cache: dict = {}


def _star_names(module: str) -> tuple:
    got = _star_cache.get(module)
    if got is None:
        got = ()
        if module in _STAR_STDLIB:
            try:
                mod = importlib.import_module(module)
                got = tuple(getattr(mod, "__all__", None) or [n for n in dir(mod) if not n.startswith("_")])
            except Exception:
                got = ()
        else:
            got = _STAR_STATIC.get(module, ())
        _star_cache[module] = got
    return got


def _py_parse(src: bytes):
    """-> (tree|None, unchecked_reason|None). Never raises."""
    if len(src) > MAX_PACKAGE_FILE_BYTES:
        return None, "file too large to scan"
    late = _dl_too_large(len(src))
    if late:
        return None, late
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return None, f"does not parse ({e.msg})"
    except (ValueError, RecursionError, MemoryError, OverflowError, TypeError) as e:
        return None, f"cannot be parsed ({type(e).__name__})"
    return tree, None


def _ticked(seq, where: str):
    """Iterate `seq`, checking the deadline every 1024 items."""
    for i, x in enumerate(seq):
        if not i & 1023:
            _dl_tick(where, 1024)
        yield x


class _ResolveBudget(Exception):
    """The per-module name-resolution step budget ran out (-> UNCHECKED, exec targets unresolved)."""


class _PyFacts:
    """Static facts about one module's source. Documented limits (no full dataflow):
      * names are tracked per module, not per scope (a name tainted anywhere is tainted everywhere);
      * a name is TAINTED when assigned (=, +=, :=, tuple/starred targets, for/with/comprehension
        targets, attribute/subscript targets taint their root name) from an expression that contains
        a network or decode call, or another tainted name, or a call to a function that returns one;
      * an exec SINK (exec/eval/compile, os.system/popen/exec*/spawn*, subprocess.*, __import__('os')
        chains, getattr(builtins, ...), builtins.__dict__[...], pickle/marshal loads) given a tainted
        argument is MALICIOUS; a network call by itself is SUSPICIOUS;
      * string constants are folded (+, ''.join, chr, [::-1], .decode, names assigned once) before the
        shell-signal regexes run; exec/eval of a folded literal is analysed as code (depth 2);
      * exec/eval/compile of a computed non-literal string is SUSPICIOUS, unless the module opens a
        constant-named file (that file becomes a scan target instead)."""

    def __init__(self, tree):
        self.alias: dict = {}
        self.consts: dict = {}
        self.imports: list = []    # (relative level, dotted module) imported, for following
        self.syspaths: list = []   # constant directories added to sys.path
        self.exec_opens: list = [] # per exec-like call: the tuple of constant files its code can come from
        self.net: list = []        # (lineno, dotted)
        self.net_const: list = []  # (lineno, dotted) network calls whose arguments are all literals
        self.run_modules: list = []  # constant runpy.run_module targets: run as __main__, full severity
        self.sinks: list = []      # (lineno, dotted, call)
        self.verdicts: list = []   # (verdict, reason)
        nodes = []
        for n in ast.walk(tree):
            nodes.append(n)
            if not len(nodes) & 1023:
                _dl_tick("python AST walk", 1024)
            if len(nodes) > _MAX_AST_NODES:
                self.verdicts.append((UNCHECKED, f"more than {_MAX_AST_NODES} AST nodes; not fully analysed"))
                break
        for n in _ticked(nodes, "python facts"):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.alias[(a.asname or a.name).split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    self.imports.append((0, a.name))
            elif isinstance(n, ast.ImportFrom):
                if n.level or n.module:
                    mod = n.module or ""
                    self.imports.append((n.level, mod))
                    self.imports.extend((n.level, f"{mod}.{a.name}" if mod else a.name)
                                        for a in n.names if a.name != "*")   # `from pkg import submodule`
                if n.module and not n.level:
                    for a in n.names:
                        if a.name == "*":
                            for nm in _star_names(n.module):
                                self.alias.setdefault(nm, f"{n.module}.{nm}")
                        else:
                            self.alias[a.asname or a.name] = f"{n.module}.{a.name}"
        counts: dict = {}
        for n in _ticked(nodes, "python facts"):
            tg = []
            if isinstance(n, ast.Assign):
                tg = n.targets
            elif isinstance(n, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr, ast.For, ast.AsyncFor, ast.comprehension)):
                tg = [n.target]
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                tg = [i.optional_vars for i in n.items if i.optional_vars is not None]
            for t in tg:
                for nm in self._target_names(t):
                    counts[nm] = counts.get(nm, 0) + 1
        for _ in range(2):
            for n in _ticked(nodes, "python facts"):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                        and counts.get(n.targets[0].id) == 1 and n.targets[0].id not in self.consts:
                    v = self.fold(n.value)
                    if v is not None:
                        self.consts[n.targets[0].id] = v
        for n in _ticked(nodes, "python facts"):   # name = <sink/module/getattr expression>: the name is an alias
            if isinstance(n, ast.Assign) and (not isinstance(n.value, ast.Call) or self._is_getattr(n.value)):
                d = self.dotted(n.value)
                if d:
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            self.alias[t.id] = d
        self.calls = [n for n in nodes if isinstance(n, ast.Call)]
        self._facts: dict = {}
        self.tainted: set = set()
        self.tainted_funcs: set = set()
        self.ctainted: set = set()          # tainted from a literal payload (decode(literal), fetch(literal URL))
        self.ctainted_funcs: set = set()
        self._taint(nodes)
        for c in _ticked(self.calls, "python facts"):
            d = self.dotted(c.func)
            if d is None:
                continue
            if self.is_net(c, d):
                self.net.append((c.lineno, d))
                if c.args and all(self._const_expr(a) for a in c.args) and self._literal_address(c):
                    self.net_const.append((c.lineno, d))
            if self.is_sink(d):
                self.sinks.append((c.lineno, d, c))
            if d in ("__import__", "importlib.import_module", "importlib.__import__", "runpy.run_module") and c.args:
                v = self.fold(c.args[0])
                if isinstance(v, str) and v and not v.startswith("."):
                    (self.run_modules if d == "runpy.run_module" else self.imports).append((0, v))
            elif d in ("sys.path.insert", "sys.path.append") and c.args:
                v = self.fold_path(c.args[1 if d.endswith("insert") and len(c.args) > 1 else 0])
                if v:
                    self.syspaths.append(v)
            elif d == "importlib.util.spec_from_file_location" and len(c.args) > 1:
                v = self.fold_path(c.args[1])
                if v:
                    self.exec_opens.append((v,))
        self.exec_like = [x for x in self.sinks if x[1] in _EXEC_CODE or x[1].startswith("runpy.")]
        self._nnodes = len(nodes)
        self._build_scopes(tree)
        self.nonverbatim: set = set()   # exec_opens groups some exec call of which transforms what it read
        for _l, d, c in self.exec_like:
            _dl_tick("python exec targets", 16)
            grp = list(self.exec_target(c)[0])
            if d == "runpy.run_path" and c.args:
                v = self.fold_path(c.args[0])
                if v:
                    grp.append(v)
            if grp:
                t = tuple(dict.fromkeys(grp))
                self.exec_opens.append(t)
                # runpy compiles the file's bytes itself: the same parse as ours
                if not d.startswith("runpy.") and not (c.args and self._verbatim_safe(c.args[0], self._scope.get(id(c)))):
                    self.nonverbatim.add(t)
        if self._over_budget:
            self.verdicts.append((UNCHECKED, "name resolution step budget exhausted; exec targets not fully resolved"))

    def _literal_address(self, c) -> bool:
        """A literal URL (scheme://...) or (host, port) tuple among the call's arguments: what a
        download-and-run fetch looks like, unlike socket.error('...') or ws.scope.get('key')."""
        for a in list(c.args) + [k.value for k in c.keywords]:
            v = self.fold(a)
            if isinstance(v, bytes):
                v = v.decode("latin-1")
            if isinstance(v, str) and _URL_LIT.match(v.strip()):
                return True
            if isinstance(a, ast.Tuple) and len(a.elts) == 2 and isinstance(self.fold(a.elts[0]), str) \
                    and isinstance(a.elts[1], ast.Constant) and isinstance(a.elts[1].value, int):
                return True
        return False

    def _open_path(self, c):
        d = self.dotted(c.func)
        if d in ("open", "io.open", "codecs.open", "builtins.open") and c.args:
            return self.fold_path(c.args[0]) or None
        f = c.func
        if isinstance(f, ast.Attribute) and f.attr in ("read_text", "read_bytes", "open") and isinstance(f.value, ast.Call):
            inner = self.dotted(f.value.func) or ""
            if inner.rsplit(".", 1)[-1] in ("Path", "PurePath", "PosixPath") and f.value.args:
                return self.fold_path(f.value) or None
        return None

    def _open_paths_in(self, e) -> list:
        return [p for n in ast.walk(e) if isinstance(n, ast.Call) for p in [self._open_path(n)] if p]

    # -- scopes and bindings (always-union name resolution) ---------------------------------
    _SCOPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef,
               ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    _COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    _NO_VALUE = object()     # binding whose value the map cannot express (parameter, except-as, from-import)

    def _build_scopes(self, tree) -> None:
        """ONE pass: every node's scope, and (scope, name) -> [(value expr | _NO_VALUE, scope it is
        evaluated in)] for every binding form. global/nonlocal re-file a scope's bindings under the
        scope they really bind. globals()/locals()/vars() writes are recorded as dynamic."""
        self._scope: dict = {}            # id(node) -> scope node
        self._up: dict = {}               # id(scope) -> enclosing scope
        self._binds: dict = {}            # (id(scope), name) -> [(value | _NO_VALUE, eval scope)]
        self._decl: dict = {}             # (id(scope), name) -> "global" | "nonlocal"
        self._dyn_names: set = set()
        self._dyn_any = False
        self._res_cache: dict = {}
        self._vinfo: dict = {}
        self._kinfo: dict = {}
        self._exec_info: dict = {}
        self._steps = 0
        self._budget = 20 * self._nnodes + 1000      # resolver steps: linear in module size
        self._over_budget = False
        mod = tree

        def bind(sc, name, value, ev):
            self._binds.setdefault((id(sc), name), []).append((value, ev))

        def bind_target(sc, t, value, ev):
            for nm in self._target_names(t):
                bind(sc, nm, value, ev)
            for x in ast.walk(t):        # globals()['s'] = ... / vars()[k] = ...
                if isinstance(x, ast.Subscript) and self._ns_call(x.value):
                    k = self.fold(x.slice)
                    if isinstance(k, str):
                        self._dyn_names.add(k)
                    else:
                        self._dyn_any = True

        def nonfunc(sc):        # walrus inside a comprehension binds in the enclosing non-comprehension scope
            while isinstance(sc, self._COMPS):
                sc = self._up.get(id(sc), mod)
            return sc

        stack = [(tree, None)]
        count = 0
        while stack:
            n, sc = stack.pop()
            count += 1
            if not count & 1023:
                _dl_tick("python scopes", 1024)
            if count > _MAX_AST_NODES:
                self._over_budget = True
                break
            if isinstance(n, self._SCOPES):
                if sc is not None:      # a def/class name binds no exec'able data: not recorded
                    self._up[id(n)] = sc
                self._scope[id(n)] = sc if sc is not None else n
                inner = n
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    a = n.args
                    for x in a.posonlyargs + a.args + a.kwonlyargs + [v for v in (a.vararg, a.kwarg) if v]:
                        bind(inner, x.arg, self._NO_VALUE, inner)
                    outer = [*a.defaults, *[d for d in a.kw_defaults if d is not None]]
                    if not isinstance(n, ast.Lambda):
                        outer += n.decorator_list + ([n.returns] if n.returns else [])
                    for x in outer:
                        stack.append((x, sc))
                    body = n.body if isinstance(n.body, list) else [n.body]
                    for x in body:
                        stack.append((x, inner))
                    continue
                if isinstance(n, ast.ClassDef):
                    for x in n.bases + n.keywords + n.decorator_list:
                        stack.append((x, sc))
                    for x in n.body:
                        stack.append((x, inner))
                    continue
                if isinstance(n, self._COMPS):
                    for k, g in enumerate(n.generators):
                        stack.append((g.iter, sc if k == 0 else inner))
                        bind_target(inner, g.target, g.iter, sc if k == 0 else inner)
                        for x in g.ifs:
                            stack.append((x, inner))
                        stack.append((g.target, inner))
                    for x in ([n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]):
                        stack.append((x, inner))
                    continue
                for x in n.body:
                    stack.append((x, n))
                continue
            self._scope[id(n)] = sc
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                for nm in n.names:
                    self._decl[(id(sc), nm)] = "global" if isinstance(n, ast.Global) else "nonlocal"
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    bind_target(sc, t, n.value, sc)
            elif isinstance(n, (ast.AugAssign, ast.AnnAssign)) and n.value is not None:
                bind_target(sc, n.target, n.value, sc)
            elif isinstance(n, ast.NamedExpr):
                bind_target(nonfunc(sc), n.target, n.value, sc)
            elif isinstance(n, (ast.For, ast.AsyncFor)):
                bind_target(sc, n.target, n.iter, sc)
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if it.optional_vars is not None:
                        bind_target(sc, it.optional_vars, it.context_expr, sc)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                bind(sc, n.name, self._NO_VALUE, sc)
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    if a.name != "*":
                        bind(sc, a.asname or a.name, self._NO_VALUE, sc)   # an imported attribute: unknown value
            elif isinstance(n, getattr(ast, "Match", ())):
                for case in n.cases:
                    for x in ast.walk(case.pattern):
                        nm = getattr(x, "name", None) if isinstance(x, (ast.MatchAs, ast.MatchStar)) else \
                            (x.rest if isinstance(x, ast.MatchMapping) else None)
                        if nm:
                            bind(sc, nm, n.subject, sc)
            elif isinstance(n, ast.Call):
                f = n.func
                if isinstance(f, ast.Attribute) and f.attr in ("update", "setdefault", "__setitem__", "pop") \
                        and self._ns_call(f.value):
                    self._dyn_any = True
                elif isinstance(f, ast.Name) and f.id in ("setattr", "delattr") and n.args and \
                        any(isinstance(x, ast.Attribute) and x.attr == "modules" for x in ast.walk(n.args[0])):
                    self._dyn_any = True
            elif isinstance(n, ast.Delete):
                for t in n.targets:
                    if isinstance(t, ast.Subscript) and self._ns_call(t.value):
                        self._dyn_any = True
            for ch in ast.iter_child_nodes(n):
                stack.append((ch, sc))
        # re-file global/nonlocal bindings under the scope they bind
        for (sid, nm), kind in list(self._decl.items()):
            got = self._binds.pop((sid, nm), None)
            if not got:
                continue
            tgt = id(mod) if kind == "global" else self._nonlocal_target(sid, nm)
            self._binds.setdefault((tgt, nm), []).extend(got)

    def _ns_call(self, e) -> bool:
        return isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id in ("globals", "locals", "vars")

    def _nonlocal_target(self, sid: int, nm: str) -> int:
        sc = self._up.get(sid)
        while sc is not None:
            if not isinstance(sc, ast.ClassDef) and (id(sc), nm) in self._binds:
                return id(sc)
            sc = self._up.get(id(sc))
        return sid

    def _lookup(self, sc, nm: str):
        """Scope node whose bindings a read of `nm` in `sc` sees (Python's LEGB, class bodies skipped
        from nested scopes), or None for a builtin / undefined name."""
        kind = self._decl.get((id(sc), nm))
        if kind == "global":
            while id(sc) in self._up:
                sc = self._up[id(sc)]
            return sc
        first = True
        for _ in range(256):
            if (id(sc), nm) in self._binds and (first or not isinstance(sc, ast.ClassDef)):
                return sc
            nxt = self._up.get(id(sc))
            if nxt is None:
                return None
            first = False
            sc = nxt
        return None

    def _step(self, k: int = 1) -> None:
        """Charge the resolver step budget (per walked node / name edge); raises _ResolveBudget."""
        self._steps += k
        _dl_tick("python name resolution", k)
        if self._steps > self._budget:
            self._over_budget = True
            raise _ResolveBudget()

    def _data_names(self, e) -> set:
        """Names read as data in `e`: not the module/function root of a called dotted name."""
        skip = set()
        for n in ast.walk(e):
            if isinstance(n, ast.Call):
                f = n.func
                while isinstance(f, ast.Attribute):
                    f = f.value
                if isinstance(f, ast.Name) and (f.id in self.alias or f.id in _BUILTINS or f is n.func):
                    skip.add(id(f))
        return {n.id for n in ast.walk(e) if isinstance(n, ast.Name) and id(n) not in skip}

    def _value_info(self, value) -> tuple:
        """(constant files opened, names read as data) of ONE bound value expression. Memoised by
        id(value): a value shared by many bindings (tuple targets, chains) is walked once."""
        got = self._vinfo.get(id(value))
        if got is None:
            self._step(sum(1 for _ in ast.walk(value)))
            got = (tuple(self._open_paths_in(value)), tuple(self._data_names(value)))
            self._vinfo[id(value)] = got
        return got

    def _key_info(self, k) -> tuple:
        """(files, unresolved, successor keys) of one (scope, name) key's own bindings. Memoised."""
        got = self._kinfo.get(k)
        if got is None:
            unres = self._dyn_any or k[1] in self._dyn_names
            paths, succ = [], {}
            for value, ev in self._binds.get(k, ()):
                self._step()
                if value is self._NO_VALUE:
                    unres = True
                    continue
                files, names = self._value_info(value)
                paths.extend(files)
                for n2 in names:
                    self._step()
                    t2 = self._lookup(ev, n2)
                    if t2 is None:
                        if self._dyn_any or n2 in self._dyn_names:
                            unres = True
                        continue
                    succ[(id(t2), n2)] = None
            got = (paths, unres, list(succ))
            self._kinfo[k] = got
        return got

    def _resolve_key(self, key) -> tuple:
        """Union of files / unresolved over everything `key` reaches. Iterative Tarjan: every strongly
        connected component settles to one cached answer, so each key and edge is walked once per module
        however many exec calls share it (the per-call re-walk was K x M, T5 review)."""
        cache = self._res_cache
        if key in cache:
            return cache[key]
        index, low, onstack, stack, counter = {}, {}, set(), [], 0
        work = [(key, 0)]
        while work:
            v, i = work[-1]
            if i == 0 and v not in index:
                index[v] = low[v] = counter
                counter += 1
                stack.append(v)
                onstack.add(v)
            succs = self._key_info(v)[2]
            descended = False
            while i < len(succs):
                w = succs[i]
                i += 1
                self._step()
                if w in cache:
                    continue
                if w not in index:
                    work[-1] = (v, i)
                    work.append((w, 0))
                    descended = True
                    break
                if w in onstack:
                    low[v] = min(low[v], index[w])
            if descended:
                continue
            work.pop()
            if work:
                u = work[-1][0]
                low[u] = min(low[u], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    onstack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                members = set(comp)
                paths, unres = [], False
                for w in comp:
                    p, u, sx = self._key_info(w)
                    paths.extend(p)
                    unres |= u
                    for x in sx:
                        if x not in members and x in cache:
                            p2, u2 = cache[x]
                            self._step(len(p2) + 1)
                            paths.extend(p2)
                            unres |= u2
                got = (tuple(dict.fromkeys(paths)), unres)
                for w in comp:
                    cache[w] = got
        return cache[key]

    def _resolve_name(self, sc, nm: str) -> tuple:
        """-> (constant files, unresolved) for EVERY binding a read of `nm` in scope `sc` can see,
        followed through the names those bindings read. No dominance reasoning: always the union.
        Linear in the module (memoised per value, per key and per settled component); step budgeted."""
        tgt = self._lookup(sc, nm)
        dyn = self._dyn_any or nm in self._dyn_names
        if tgt is None:
            return (), dyn
        try:
            files, unres = self._resolve_key((id(tgt), nm))
        except _ResolveBudget:
            return (), True
        return files, unres or dyn

    # -- verbatim reads (T5 ruling: when an unparseable exec candidate may be discarded) ---------
    _OPENERS = frozenset({"open", "io.open", "builtins.open", "codecs.open"})
    _READ_MODES = frozenset({"r", "rb", "rt", "br", "tr", "U", "rU", "Ur"})

    @staticmethod
    def _utf8_const(e) -> bool:
        return isinstance(e, ast.Constant) and isinstance(e.value, str) and \
            e.value.lower().replace("_", "-") in ("utf-8", "utf8")

    def _verbatim_open(self, e) -> bool:
        """A call of open / io.open / codecs.open on (c), (c, 'r'|'rb'), or codecs' (c, 'r', 'utf-8'):
        bytes or UTF-8 text, nothing else."""
        if not isinstance(e, ast.Call) or not e.args or len(e.args) > 3:
            return False
        d = self.dotted(e.func)
        if d not in self._OPENERS:
            return False
        if len(e.args) > 1 and not (isinstance(e.args[1], ast.Constant) and e.args[1].value in self._READ_MODES):
            return False
        if len(e.args) == 3:
            a = e.args[2]
            if d == "codecs.open":
                if not self._utf8_const(a):
                    return False
            elif not (isinstance(a, ast.Constant) and type(a.value) is int):   # buffering
                return False
        for kw in e.keywords:
            if kw.arg == "mode":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value in self._READ_MODES):
                    return False
            elif kw.arg == "encoding":
                if not self._utf8_const(kw.value):
                    return False
            elif kw.arg == "errors":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value == "strict"):
                    return False
            elif kw.arg not in ("buffering", "newline", "closefd"):
                return False
        return True

    def _binding_values(self, sc, nm: str):
        """Every (value, eval scope) a read of `nm` in `sc` can see, or None when one is inexpressible."""
        tgt = self._lookup(sc, nm) if sc is not None else None
        if tgt is None or self._dyn_any or nm in self._dyn_names:
            return None
        vals = self._binds.get((id(tgt), nm), ())
        if not vals or any(v is self._NO_VALUE for v, _ev in vals):
            return None
        return vals

    def _verbatim_safe(self, e, sc) -> bool:
        try:
            return self.verbatim(e, sc)
        except _ResolveBudget:
            return False

    def verbatim(self, e, sc, d: int = 0) -> bool:
        """True when EVERY way `e` gets its value is the unmodified contents of a file: f.read() of a
        verbatim open, Path(c).read_text()/read_bytes() (UTF-8 at most), names bound only to such reads
        (through plain name-to-name chains), or compile() of one. Anything in between (.decode, a slice,
        replace, a call, an encoding other than UTF-8) is not verbatim."""
        if d > 16:
            return False
        self._step()
        if isinstance(e, ast.Name):
            vals = self._binding_values(sc, e.id)
            return vals is not None and all(self.verbatim(v, ev, d + 1) for v, ev in vals)
        if not isinstance(e, ast.Call):
            return False
        f = e.func
        if (self.dotted(f) or "") in ("compile", "builtins.compile"):
            return bool(e.args) and self.verbatim(e.args[0], sc, d + 1)
        if not isinstance(f, ast.Attribute):
            return False
        if f.attr == "read" and not e.args and not e.keywords:
            r = f.value
            if self._verbatim_open(r):
                return True
            if isinstance(r, ast.Name):
                vals = self._binding_values(sc, r.id)
                return vals is not None and all(self._verbatim_open(v) for v, _ev in vals)
            return False
        if f.attr in ("read_text", "read_bytes") and not e.args and isinstance(f.value, ast.Call) \
                and (self.dotted(f.value.func) or "").rsplit(".", 1)[-1] in ("Path", "PurePath", "PosixPath"):
            return all((kw.arg == "encoding" and self._utf8_const(kw.value)) or
                       (kw.arg == "errors" and isinstance(kw.value, ast.Constant) and kw.value.value == "strict")
                       for kw in e.keywords)
        return False

    def exec_target(self, call) -> tuple:
        """-> (constant files opened in this call's arguments or bound, by ANY binding, to a name its
        arguments read; whether some binding of the code argument cannot be expressed). Cached."""
        got = self._exec_info.get(id(call))
        if got is None:
            sc = self._scope.get(id(call))
            out: list = []
            unres = False
            for k, a in enumerate(list(call.args) + [kw.value for kw in call.keywords]):
                out.extend(self._open_paths_in(a))
                for nm in self._data_names(a):
                    o, u = self._resolve_name(sc, nm) if sc is not None else ((), True)
                    out.extend(o)
                    if k == 0:
                        unres |= u
            got = (list(dict.fromkeys(out)), unres)
            self._exec_info[id(call)] = got
        return got

    def arg_open_paths(self, call) -> list:
        return self.exec_target(call)[0]

    @staticmethod
    def _is_getattr(v) -> bool:
        return isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "getattr"

    # -- constant folding ------------------------------------------------------------------
    def fold(self, node, d: int = 0):
        """str/bytes value of an expression built from literals, or None."""
        if d > 24:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, (str, bytes)) else None
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = self.fold(node.left, d + 1), self.fold(node.right, d + 1)
            return a + b if a is not None and b is not None and type(a) is type(b) else None
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            sl = node.slice
            if sl.lower is None and sl.upper is None and isinstance(sl.step, ast.UnaryOp) \
                    and isinstance(sl.step.op, ast.USub) and isinstance(sl.step.operand, ast.Constant) \
                    and sl.step.operand.value == 1:
                v = self.fold(node.value, d + 1)
                return v[::-1] if v is not None else None
            return None
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id == "chr" and len(node.args) == 1 \
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int) \
                    and 0 <= node.args[0].value < 0x110000:
                return chr(node.args[0].value)
            if isinstance(f, ast.Attribute) and not node.keywords:
                if f.attr == "join" and len(node.args) == 1:
                    sep, items = self.fold(f.value, d + 1), self._items(node.args[0], d + 1)
                    if isinstance(sep, str) and items is not None and all(isinstance(i, str) for i in items):
                        return sep.join(items)
                elif f.attr in ("decode", "encode") and len(node.args) <= 1:
                    enc = "utf-8"
                    if node.args:
                        a0 = node.args[0]
                        enc = a0.value.lower() if isinstance(a0, ast.Constant) and isinstance(a0.value, str) else ""
                    v = self.fold(f.value, d + 1)
                    if enc in ("utf-8", "utf8", "ascii", "latin-1", "latin1"):
                        if f.attr == "decode" and isinstance(v, bytes):
                            return v.decode(enc, "replace")
                        if f.attr == "encode" and isinstance(v, str):
                            return v.encode(enc, "replace")
        return None

    def _items(self, node, d: int):
        if isinstance(node, (ast.List, ast.Tuple)):
            out = [self.fold(e, d + 1) for e in node.elts]
            return None if any(o is None for o in out) else out
        if isinstance(node, (ast.GeneratorExp, ast.ListComp)) and len(node.generators) == 1:
            g = node.generators[0]
            if not g.ifs and isinstance(g.target, ast.Name) and isinstance(g.iter, (ast.List, ast.Tuple)) \
                    and all(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in g.iter.elts) \
                    and isinstance(node.elt, ast.Call) and isinstance(node.elt.func, ast.Name) \
                    and node.elt.func.id == "chr" and len(node.elt.args) == 1 \
                    and isinstance(node.elt.args[0], ast.Name) and node.elt.args[0].id == g.target.id:
                try:
                    return [chr(e.value) for e in g.iter.elts]
                except (ValueError, OverflowError):
                    return None
        return None

    def fold_path(self, node, d: int = 0):
        """Best-effort relative path: literals, os.path.join(...) and Path(...) / 'x' pieces."""
        if d > 12:
            return None
        v = self.fold(node)
        if isinstance(v, str):
            return v
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            r = self.fold_path(node.right, d + 1)
            if r is None:
                return None
            left = self.fold_path(node.left, d + 1) or ""
            return f"{left}/{r}" if left else r
        if isinstance(node, ast.Call):
            nm = (self.dotted(node.func) or "").rsplit(".", 1)
            if nm[-1] in ("join", "Path", "PurePath", "PosixPath") and (nm[-1] != "join" or nm[0:1] in (["os.path"], ["posixpath"])
                                                                            or ".".join(nm) == "os.path.join"):
                parts = [p for p in (self.fold_path(a, d + 1) for a in node.args) if p]
                return "/".join(parts) if parts else ""
        return None

    # -- name resolution -------------------------------------------------------------------
    def dotted(self, node) -> str | None:
        parts = []
        for _ in range(64):
            if isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            else:
                break
        else:
            return None
        base = None
        if isinstance(node, ast.Name):
            base = self.alias.get(node.id, node.id)
        elif isinstance(node, ast.Call):
            f = self.dotted(node.func) if not isinstance(node.func, ast.Call) else None
            a = node.args
            if f in ("__import__", "importlib.import_module") and a and isinstance(a[0], ast.Constant) \
                    and isinstance(a[0].value, str):
                base = a[0].value
            elif f in ("vars", "dir") and len(a) == 1:
                base = self.dotted(a[0])
            elif f in ("globals", "locals") and not a:
                base = "<globals>"
            elif f == "getattr" and len(a) >= 2:
                inner = self.dotted(a[0])
                if inner is not None:
                    if isinstance(a[1], ast.Constant) and isinstance(a[1].value, str):
                        base = f"{inner}.{a[1].value}"
                    else:
                        v = self.fold(a[1])
                        base = f"{inner}.{v}" if isinstance(v, str) else f"{inner}.<dynamic>"
        elif isinstance(node, ast.Subscript):
            inner = self.dotted(node.value)
            if inner is not None and inner.endswith(".__dict__"):
                inner = inner[:-len(".__dict__")]
            key = self.fold(node.slice)
            if inner is not None:
                if inner == "<globals>" and isinstance(key, str) and key in _BUILTINS:
                    base = "builtins"
                else:
                    base = f"{inner}.{key}" if isinstance(key, str) else f"{inner}.<dynamic>"
        if base is None:
            return None
        if base.split(".")[0] in _BUILTINS:
            base = "builtins" + base[len(base.split(".")[0]):]
        if base.startswith("builtins.__dict__."):
            base = "builtins." + base[len("builtins.__dict__."):]
        out = ".".join([base] + parts[::-1])
        return out.replace(".__dict__.", ".") if out.startswith("builtins.") else out

    def is_net(self, call, d: str) -> bool:
        if d in _NET_BENIGN or d == "urllib.parse" or d.startswith("urllib.parse."):
            return False
        return any(d == p or d.startswith(p + ".") for p in _NET_PREFIXES)

    def is_decode(self, call, d: str | None) -> bool:
        if d is not None:
            if d in _DECODE_EXACT or d.rsplit(".", 1)[-1] in _DECODE_ATTRS:
                return True
        f = call.func
        if isinstance(f, ast.Attribute):
            if f.attr in _DECODE_ATTRS:
                return True
            if f.attr in ("decode", "encode") and call.args and isinstance(call.args[0], ast.Constant) \
                    and isinstance(call.args[0].value, str) and call.args[0].value.lower() in _DECODE_CODECS:
                return True
        return False

    @staticmethod
    def is_sink(d: str) -> bool:
        return d in _SINK_EXACT or d.startswith(_SINK_PREFIX)

    def _expr_facts(self, e):
        """(has network/decode call, names read) for one expression, cached."""
        k = id(e)
        got = self._facts.get(k)
        if got is None:
            direct, cdirect, names = False, False, set()
            for n in ast.walk(e):
                if isinstance(n, ast.Call):
                    d = self.dotted(n.func)
                    if (d is not None and self.is_net(n, d)) or self.is_decode(n, d):
                        direct = True
                        if n.args and all(self._const_expr(a) for a in n.args):
                            cdirect = True   # decodes a literal / fetches a literal URL
                elif isinstance(n, ast.Name):
                    names.add(n.id)
            got = (direct, frozenset(names), cdirect)
            self._facts[k] = got
        return got

    def tainted_expr(self, e) -> bool:
        direct, names, _c = self._expr_facts(e)
        return direct or bool(names & self.tainted) or bool(names & self.tainted_funcs)

    def const_tainted_expr(self, e) -> bool:
        """Like tainted_expr, but only for payloads derived from a literal: decode(literal) or a fetch
        of a literal URL, directly or through names assigned from one."""
        _d, names, cdirect = self._expr_facts(e)
        return cdirect or bool(names & self.ctainted) or bool(names & self.ctainted_funcs)

    def _const_expr(self, e, d: int = 0) -> bool:
        if d > 8:
            return False
        if self.fold(e) is not None:
            return True
        if isinstance(e, ast.Constant):
            return True
        if isinstance(e, (ast.Tuple, ast.List)):
            return all(self._const_expr(x, d + 1) for x in e.elts)
        return self._const_source(e, d)

    _RES_READ = ("importlib.resources.read_text", "importlib.resources.read_binary", "importlib_resources.read_text",
                 "importlib_resources.read_binary", "pkgutil.get_data")

    def _const_source(self, e, d: int) -> bool:
        """A read of a constant-named file shipped in the package: `open` of a constant then .read(), Path(<const>)
        .read_*(), pkgutil.get_data(<const>, <const>), importlib.resources.read_text/read_binary(<const>,
        <const>) and resources.files(<const>).joinpath(<const>).read_*(). Its bytes are as fixed as a literal."""
        if not isinstance(e, ast.Call):
            return False
        dn = self.dotted(e.func) or ""
        if dn in self._RES_READ:
            return bool(e.args) and all(self._const_expr(a, d + 1) for a in e.args)
        f = e.func
        if not (isinstance(f, ast.Attribute) and f.attr in ("read", "read_text", "read_bytes")):
            return False
        if self._open_path(e):
            return True                                      # Path(<const>).read_*()
        v = f.value
        if isinstance(v, ast.Call):
            if self._open_path(v):
                return True                                  # open-of-constant then .read()
            return self._res_traversable(v, d + 1)
        return False

    def _res_traversable(self, e, d: int) -> bool:
        """files(<const>)[.joinpath(<const>) | / <const>]... chain with constant pieces."""
        for _ in range(8):
            if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Div) and self._const_expr(e.right, d + 1):
                e = e.left
                continue
            if not isinstance(e, ast.Call):
                return False
            dn = self.dotted(e.func) or ""
            if dn in ("importlib.resources.files", "importlib_resources.files"):
                return bool(e.args) and all(self._const_expr(a, d + 1) for a in e.args)
            if isinstance(e.func, ast.Attribute) and e.func.attr == "joinpath" and e.args \
                    and all(self._const_expr(a, d + 1) for a in e.args):
                e = e.func.value
                continue
            return False
        return False

    @staticmethod
    def _target_names(t) -> list:
        out, stack = [], [t]
        while stack:
            x = stack.pop()
            if isinstance(x, ast.Name):
                out.append(x.id)
            elif isinstance(x, (ast.Tuple, ast.List)):
                stack.extend(x.elts)
            elif isinstance(x, ast.Starred):
                stack.append(x.value)
            elif isinstance(x, (ast.Attribute, ast.Subscript)):
                stack.append(x.value)
        return out

    def _taint(self, nodes) -> None:
        flows = []   # (target names, source expr)
        funcs = []   # (func name, [return exprs])
        for n in nodes:
            if isinstance(n, ast.Assign):
                flows.append(([x for t in n.targets for x in self._target_names(t)], n.value))
            elif isinstance(n, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                flows.append((self._target_names(n.target), n.value))
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                flows.append((self._target_names(n.target), n.iter))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if it.optional_vars is not None:
                        flows.append((self._target_names(it.optional_vars), it.context_expr))
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs.append((n.name, [r.value for r in ast.walk(n) if isinstance(r, ast.Return) and r.value]))
        self._flows = flows
        for _ in range(12):
            _dl_tick("python taint", len(flows) + len(funcs) + 1)
            changed = False
            for names, src in _ticked(flows, "python taint"):
                if self.tainted_expr(src):
                    for nm in names:
                        if nm not in self.tainted:
                            self.tainted.add(nm)
                            changed = True
                if self.const_tainted_expr(src):
                    for nm in names:
                        if nm not in self.ctainted:
                            self.ctainted.add(nm)
                            changed = True
            for name, rets in funcs:
                if name not in self.tainted_funcs and any(self.tainted_expr(r) for r in rets):
                    self.tainted_funcs.add(name)
                    changed = True
                if name not in self.ctainted_funcs and any(self.const_tainted_expr(r) for r in rets):
                    self.ctainted_funcs.add(name)
                    changed = True
            if not changed:
                break

    def arg_strings(self, call) -> list:
        """Folded string value of each argument; a list/tuple of literals is joined with spaces
        (an argv) so `['curl', '-o', 'x', url]` reads as one command line."""
        out = []
        for a in list(call.args) + [k.value for k in call.keywords]:
            v = self.fold(a)
            if v is None and isinstance(a, (ast.List, ast.Tuple)):
                items = [self.fold(e) for e in a.elts]
                if any(i is not None for i in items):
                    v = " ".join(("?" if i is None else (i.decode("latin-1") if isinstance(i, bytes) else i))
                                 for i in items)
            if isinstance(v, bytes):
                v = v.decode("latin-1")
            if isinstance(v, str) and 4 <= len(v) <= _STR_SCAN_MAX:
                out.append(v)
        return out[:20]


_STR_SCAN_MAX = 64 * 1024
_URL_LIT = re.compile(r"(?i)^(?:https?|ftps?|wss?)://[^\s/]+")


def _analyse_py_full(src: bytes, _depth: int = 0, strict: bool = False, reach: int = 0):
    """-> ([(verdict, reason)], unchecked_reason, imports, exec_opens, syspaths). Reasons carry `line N`.
    strict (a .pth line, which site.py exec()s): exec/eval/compile of a computed string is MALICIOUS.
    reach > 0: the module was only IMPORTED (by setup code, `reach` hops away), not run: a tainted sink
    is MALICIOUS only when the payload derives from a literal (decode(literal) / fetch(literal URL));
    otherwise it caps at SUSPICIOUS. Network-alone and computed-exec findings are reported only for
    modules directly imported (reach 1); deeper library code is not judged on them."""
    tree, bad = _py_parse(src)
    if tree is None:
        return [], bad, [], [], [], [], set()
    f = _PyFacts(tree)
    out = list(f.verdicts)
    for line, d, call in f.sinks:
        args = list(call.args) + [k.value for k in call.keywords]
        if any(f.tainted_expr(a) for a in args):
            sev = MALICIOUS if not reach or any(f.const_tainted_expr(a) for a in args) else SUSPICIOUS
            out.append((sev, f"line {line}: {d} executes data derived from a network read or a decode"))
            continue
        strings = f.arg_strings(call)
        hit = False
        for sval in strings:
            sig = []
            long_line = _regex_layer(sval, sig)
            if long_line and not sig:
                out.append((SUSPICIOUS, f"line {line}: {d} argument: {long_line}"))
            if sig:
                out.append((MALICIOUS, f"line {line}: {d} runs a command: {sig[0]}"))
                hit = True
                break
        if hit:
            continue
        if d.startswith(_SHELLISH) and any(_FETCH_CMD.search(s) for s in strings):
            out.append((SUSPICIOUS, f"line {line}: {d} shells out to a download tool"))
        if d in _EXEC_CODE and call.args:
            a0 = call.args[0]
            v = f.fold(a0)
            if v is not None:
                if _depth < 2:
                    code = v if isinstance(v, bytes) else v.encode("utf-8", "replace")
                    inner = _analyse_py_full(code, _depth + 1, strict, reach)[0]
                    for iv, ir in inner:
                        out.append((iv, f"line {line}: in exec'd string, {ir}"))
            elif reach <= 1 and (strict or not f.arg_open_paths(call) or f.exec_target(call)[1]) and \
                    not (isinstance(a0, ast.Call) and (f.dotted(a0.func) or "") in _EXEC_CODE):
                out.append((MALICIOUS if strict else SUSPICIOUS, f"line {line}: {d} of a computed non-literal string"))
    if reach <= 1:
        for line, d in f.net[:3]:
            out.append((SUSPICIOUS, f"line {line}: network access in install-time code ({d})"))
    else:   # deep library code: only a fetch of a literal URL/host (download-and-run shape) is reported
        for line, d in f.net_const[:3]:
            out.append((SUSPICIOUS, f"line {line}: fetch of a literal address in imported code ({d})"))
    imports, opens = list(dict.fromkeys(f.imports)), list(dict.fromkeys(f.exec_opens))
    syspaths, runmods = list(dict.fromkeys(f.syspaths)), list(dict.fromkeys(f.run_modules))
    for what, lst, cap in (("imports", imports, _MAX_FOLLOW_IMPORTS), ("run_module targets", runmods, _MAX_FOLLOW_IMPORTS),
                           ("sys.path entries", syspaths, _MAX_FOLLOW_SYSPATHS)):
        if len(lst) > cap:
            out.append((UNCHECKED, f"more than {cap} {what}; the rest are not followed"))
            del lst[cap:]
    if sum(len(g) for g in opens) > _MAX_FOLLOW_OPENS:
        out.append((UNCHECKED, f"more than {_MAX_FOLLOW_OPENS} exec'd file candidates; the rest are not followed"))
        n, keep = 0, []
        for g in opens:
            if n + len(g) > _MAX_FOLLOW_OPENS:
                break
            keep.append(g)
            n += len(g)
        opens = keep
    return out, None, imports, opens, syspaths, runmods, f.nonverbatim


def _analyse_py(src: bytes) -> tuple[list, str | None]:
    found, bad = _analyse_py_full(src)[:2]
    return found, bad


def _pth_line_malicious(line: str) -> bool:
    """A .pth `import` line is exec()ed by site.py. MALICIOUS when the line itself fetches or decodes
    (any network/decode call), runs a non-exec sink (os.system, subprocess, pickle...), or exec/eval/
    compiles something that is not a literal; a literal is folded and analysed as code, so coverage's
    `exec('import os ...')` is judged by what it runs. AST based, never substrings."""
    tree, bad = _py_parse(line.encode("utf-8", "replace"))
    if tree is None:
        return bool(_PTH_FALLBACK.search(line))
    f = _PyFacts(tree)
    if f.net or any(f.is_decode(c, f.dotted(c.func)) for c in f.calls):
        return True
    if any(d not in _EXEC_CODE for _l, d, _c in f.sinks):
        return True
    found = _analyse_py_full(line.encode("utf-8", "replace"), strict=True)[0]
    return any(v == MALICIOUS for v, _ in found)


_PTH_FALLBACK = re.compile(r"\b(?:exec|eval)\s*\(|\b(?:b64decode|decompress|unhexlify|urlopen|fromhex)\s*\(|"
                           r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(")


_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=]")   # PEP 263, as the tokenizer looks for it
# Windows ANSI code pages and latin-1: what open() without an encoding may decode an exec'd file with
_LOCALE_CODECS = ("cp1252", "latin-1", "cp1250", "cp1251", "cp1253", "cp1254", "cp1255", "cp1256", "cp1257",
                  "cp1258", "cp874", "cp932", "cp936", "cp949", "cp950")
_PROSE_SAMPLE_LINES = 200
_PROSE_SAMPLE_BYTES = 64 * 1024


def _discardable(data: bytes, bad: str) -> bool:
    """Conditions (2)-(4) of the T5 ruling for an unparseable exec'd file: strict UTF-8 and no coding
    cookie on lines 1-2; the failure was a SyntaxError (not Recursion/Memory/ValueError, not a cap);
    prose-shaped: at least half of the sampled non-blank, non-comment lines fail ast.parse on their own
    (each stripped of indentation, so a code body's indented lines are judged as code)."""
    if not bad.startswith("does not parse"):
        return False
    if data.startswith(b"\xef\xbb\xbf"):
        # a BOM moves the cookie off column 0 for _COOKIE, and a BOM + non-UTF-8 cookie is a SyntaxError
        # for ast.parse(bytes) while exec(text-read-as-utf-8-sig) runs the code
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if any(_COOKIE.match(ln) for ln in data.splitlines()[:2]):
        return False
    sample, size = [], 0
    for ln in text.splitlines():
        t = ln.strip()
        if not t or t.startswith("#"):
            continue
        sample.append(t)
        size += len(t)
        if len(sample) >= _PROSE_SAMPLE_LINES or size >= _PROSE_SAMPLE_BYTES:
            break
    if not sample:
        return False
    if _dl_too_large(size + len(sample)):
        return False   # the per-line parses would not fit the deadline: the file stays flagged
    if not data.isascii():
        # open(c) without an encoding decodes with the LOCALE's codec (cp1252 on Windows before 3.15 without
        # PYTHONUTF8; a CJK code page elsewhere), and exec(str) runs whatever that text is. Discard only when
        # no such decoding parses either. (ASCII bytes decode the same under all of them.)
        seen = {text}
        for codec in _LOCALE_CODECS:
            try:
                alt = data.decode(codec)
            except UnicodeDecodeError:
                continue   # reading it would raise: nothing runs
            if alt in seen:
                continue
            seen.add(alt)
            if _dl_too_large(len(data)):
                return False
            try:
                ast.parse(alt)
                return False
            except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError, TypeError):
                pass
    fails = 0
    for k, t in enumerate(sample):
        _dl_tick("prose check", 16)
        try:
            ast.parse(t)
        except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError, TypeError):
            fails += 1
    return 2 * fails >= len(sample)


def _norm_join(root: str, name: str) -> str | None:
    n = os.path.normpath(os.path.join(root, name)).replace(os.sep, "/")
    if n.startswith("/") or n == ".." or n.startswith("../") or "\x00" in n:
        return None
    return "" if n == "." else n


class _PkgScan:
    def __init__(self, res: ArtifactResult):
        self.res = res
        self.budget = MAX_PACKAGE_READ_BYTES
        self.backend: list = []     # [(project-relative dir, project root)] from pyproject.toml
        self.suspicious_names: set = set()
        self.pending: dict = {}     # member name -> (root, opened, reach): in-project files the scanned code pulls in
        self.members: set | None = None   # every regular member name of an archive (None for a directory)
        self.files: dict = {}       # archive members cached in memory during the single decompression pass
        self.uncached: set = set()  # members not cached (over the per-file cap or the read budget)
        self.parsed: dict = {}      # member name -> parsed as Python
        self.bad_why: dict = {}     # exec'd member name -> why it does not parse
        self.prose: dict = {}       # exec'd unparseable member -> may be discarded (see _discardable)
        self.groups: dict = {}      # (exec'ing file, candidate member names of one exec call) -> all reads verbatim
        self.done: dict = {}        # member name -> reach it was scanned at (rescanned if later reached lower)
        self.nfiles = 0

    def unchecked(self, why: str) -> None:
        if why not in self.res.reasons:
            self.res.raise_to(UNCHECKED, why)

    def finish(self) -> None:
        """An exec candidate that does not parse HERE may still run elsewhere (a PEP 263 cookie exec(str)
        ignores, a transform between read and exec, syntax newer than this interpreter), so it makes the
        exec SUSPICIOUS. It is discarded (contributes nothing: exec of it raises SyntaxError) only when
        all hold (T5 ruling): (1) every binding path from the file to the exec is a verbatim read,
        (2) the bytes are strict UTF-8 with no coding cookie on lines 1-2, (3) the failure is a
        SyntaxError, (4) it is prose-shaped (_discardable). When EVERY candidate read fails to parse,
        that is odd enough to warn whatever the shape.
        Residual (documented): a prose-shaped file (e.g. most lines inside a docstring) whose only
        unparseable construct is syntax newer than this interpreter (3.14-only) is discarded."""
        for (label, cands), verbatim in self.groups.items():
            seen = [c for c in cands if c in self.parsed]
            bad = [c for c in seen if not self.parsed[c]]
            if not bad:
                continue
            if len(bad) == len(seen):
                why = "; ".join(f"{c} ({self.bad_why.get(c, 'unparseable')})" for c in seen[:3])
                self.res.raise_to(SUSPICIOUS, f"{label}: every file it exec()s is not parseable Python: {why}")
                continue
            for c in bad:
                if verbatim and self.prose.get(c):
                    continue
                how = "read verbatim but not provably prose" if verbatim else "transformed between read and exec"
                self.res.raise_to(SUSPICIOUS, f"{label}: exec()s {c}, which {self.bad_why.get(c, 'does not parse')} "
                                              f"here, yet may run elsewhere ({how})")

    def take(self, label: str, size: int | None, read) -> bytes | None:
        """Read one member under the per-file and total caps. None = skipped (already recorded)."""
        if size is not None and size > MAX_PACKAGE_FILE_BYTES:
            self.unchecked(f"{label}: {size} bytes exceeds the {MAX_PACKAGE_FILE_BYTES} scan cap")
            return None
        if self.budget <= 0:
            self.unchecked(f"{label}: package read budget ({MAX_PACKAGE_READ_BYTES} bytes) exhausted")
            return None
        try:
            data = read(MAX_PACKAGE_FILE_BYTES + 1)
        except _PkgCap:
            raise
        except Exception as e:
            self.unchecked(f"{label}: unreadable ({type(e).__name__})")
            return None
        if len(data) > MAX_PACKAGE_FILE_BYTES:
            self.unchecked(f"{label}: exceeds the {MAX_PACKAGE_FILE_BYTES} scan cap")
            return None
        self.budget -= len(data)
        return data

    def count_file(self) -> bool:
        self.nfiles += 1
        if self.nfiles > _MAX_BACKEND_FILES:
            if self.nfiles == _MAX_BACKEND_FILES + 1:
                self.unchecked(f"more than {_MAX_BACKEND_FILES} build-backend/imported/opened files; rest not scanned")
            return False
        return True

    def py(self, label: str, data: bytes, floor: str | None = None, why: str = "",
           root: str = "", opened: bool = False, reach: int = 0) -> None:
        """Analyse one Python file, then queue every in-project module it imports (breadth first, under
        the file/byte caps) and every constant file whose contents it exec()s."""
        found, bad, imports, opens, syspaths, runmods, nonverbatim = _analyse_py_full(data, reach=reach)
        self.parsed[label] = not bad
        if bad:
            if opened:     # judged per exec call in finish()
                self.bad_why[label] = bad
                self.prose[label] = _discardable(data, bad)
            else:
                self.unchecked(f"{label}: {bad}")
        if floor:
            self.res.raise_to(floor, f"{label}: {why}")
        for v, r in found:
            msg = f"{label}: {r}"
            if msg in self.res.reasons:     # a rescan at lower reach repeats reasons: raise the verdict only
                if _RANK[v] > _RANK[self.res.verdict]:
                    self.res.verdict = v
            else:
                self.res.raise_to(v, msg)
        self.queue(label, root, imports, opens, syspaths, reach, runmods, nonverbatim)

    def queue(self, label: str, root: str, imports: list, opens: list, syspaths: list, reach: int = 0,
              runmods: tuple = (), nonverbatim: set = frozenset()) -> None:
        base = posixpath.dirname(label)
        roots = [root, _norm_join(root, "src"), base] + [_norm_join(root, sp) for sp in syspaths] \
            + [b for b, _r in self.backend]
        roots = [r for r in dict.fromkeys(roots) if r is not None]
        names = []   # (member name, opened, runs as code: reach 0)
        for lvl, mod, full in [(a, b, False) for a, b in imports] + [(a, b, True) for a, b in runmods]:
            parts = [x for x in mod.split(".") if x]
            if lvl:
                b = base
                for _ in range(lvl - 1):
                    b = posixpath.dirname(b)
                bases = [b]
                if not parts:
                    names.append((_norm_join(b, "__init__.py"), False, False))
            else:
                bases = roots
            for b in bases:
                for k in range(1, len(parts) + 1):
                    pre = "/".join(parts[:k])
                    names.append((_norm_join(b, pre + "/__init__.py"), False, False))
                    if k == len(parts):
                        names.append((_norm_join(b, pre + ".py"), False, full))
                        if full:   # run_module of a package runs its __main__
                            names.append((_norm_join(b, pre + "/__main__.py"), False, True))
        for grp in opens:
            cands = []
            for o in grp:
                for b in dict.fromkeys([root, base]):
                    nm = _norm_join(b, o)
                    if nm:
                        cands.append(nm)
                        names.append((nm, True, True))
            if cands:
                key = (label, tuple(dict.fromkeys(cands)))
                self.groups[key] = self.groups.get(key, True) and grp not in nonverbatim
        for name, op, full in names:
            r = 0 if full else reach + 1     # exec'd / run_path'd / run_module'd files keep full severity
            if not name or self.done.get(name, 1 << 30) <= r:
                continue
            old = self.pending.get(name)
            if old is None and len(self.pending) >= _MAX_PENDING:
                self.unchecked(f"more than {_MAX_PENDING} queued module/file candidates; the rest are not followed")
            elif old is None:
                self.pending[name] = (root, op, r)
            elif old is not None and r < old[2]:
                self.pending[name] = (root, op or old[1], r)

    def pth(self, label: str, data: bytes) -> None:
        text = data.decode("utf-8", "replace")
        for i, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):   # site.py's universal newlines only
            if not line.startswith(("import ", "import\t")):
                continue
            self.res.raise_to(SUSPICIOUS, f"{label}:{i}: .pth import line runs at every interpreter start")
            late = _dl_too_large(len(line))
            if late:   # not parsed: only the substring fallback below judges it
                self.res.raise_to(UNCHECKED, f"{label}:{i}: .pth import line {late}", pin=True)
            if _pth_line_malicious(line):
                self.res.raise_to(MALICIOUS, f"{label}:{i}: .pth line executes, decodes or fetches code")

    def pyproject(self, label: str, data: bytes, root: str) -> None:
        text = data.decode("utf-8", "replace")
        be, bp = None, []
        try:
            import tomllib
        except ImportError:
            tomllib = None
        if tomllib is not None:
            try:
                bs = tomllib.loads(text).get("build-system", {})
            except (tomllib.TOMLDecodeError, RecursionError, ValueError):
                self.unchecked(f"{label}: does not parse as TOML")
                return
            be, bp = bs.get("build-backend"), bs.get("backend-path", [])
        else:
            m = re.search(r'(?m)^\s*build-backend\s*=\s*["\']([^"\']+)["\']', text)
            be = m.group(1) if m else None
            m = re.search(r'(?ms)^\s*backend-path\s*=\s*\[(.*?)\]', text)
            bp = re.findall(r'["\']([^"\']*)["\']', m.group(1)) if m else []
        if not isinstance(bp, list) or not all(isinstance(x, str) for x in bp) or (be is not None and not isinstance(be, str)):
            self.unchecked(f"{label}: build-system keys have unexpected types")
            return
        for entry in bp:
            joined = _norm_join(root, entry) if not os.path.isabs(entry) else None
            if joined is None or (root and not (joined == root or joined.startswith(root + "/"))):
                self.res.raise_to(SUSPICIOUS, f"{label}: backend-path {entry!r} points outside the project")
                continue
            self.backend.append((joined, root))

    def backend_root(self, name: str):
        if not name.endswith(".py"):
            return None
        for b, r in self.backend:
            if b == "" or name.startswith(b + "/"):
                return r
        return None

class _PkgCap(Exception):
    pass


class _CapReader:
    """Counts decompressed bytes handed to tarfile; stops a gzip/bz2/xz bomb."""

    def __init__(self, f):
        self.f, self.n = f, 0

    def read(self, n=-1):
        _dl_tick("archive decompression", 128)
        data = self.f.read(n)
        self.n += len(data)
        if self.n > MAX_PACKAGE_DECOMPRESSED:
            raise _PkgCap(f"archive decompresses past {MAX_PACKAGE_DECOMPRESSED} bytes")
        return data


def _norm_member(name: str) -> str:
    n = name.replace("\\", "/")
    while n.startswith("./"):
        n = n[2:]
    return n


def _classify_member(n: str):
    parts = n.split("/")
    base, depth = parts[-1], len(parts) - 1
    if base in _CUSTOMIZE:
        return "custom"
    # wheel `<name>.data/purelib|platlib/x.pth` is moved to site-packages top by the installer
    if depth == 2 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib") and base.endswith(".pth"):
        return "pth"
    if depth <= 1:
        if base == "setup.py":
            return "setup"
        if base == "pyproject.toml":
            return "pyproject"
        if base.endswith(".pth"):
            return "pth"
    return None


_MAX_CACHED_OTHER_BYTES = 16 * 1024   # non-Python members cached so an exec'd data file can be judged


def _visit_pass1(sc: _PkgScan, n: str, size, read) -> None:
    """Single decompression pass: remember every regular member name and cache the ones that can matter
    (Python, .pth, pyproject and small files) under the per-file and total read caps."""
    if len(sc.members) < 4 * MAX_PACKAGE_MEMBERS:
        sc.members.add(n)
    if not (n.endswith((".py", ".pth", ".toml")) or (size is not None and size <= _MAX_CACHED_OTHER_BYTES)):
        return
    if size is not None and size > MAX_PACKAGE_FILE_BYTES:
        sc.uncached.add(n)
        return
    if sc.budget <= 0 or (size is not None and size > sc.budget):
        sc.uncached.add(n)
        return
    try:
        data = read(MAX_PACKAGE_FILE_BYTES + 1)
    except _PkgCap:
        raise
    except Exception:
        sc.uncached.add(n)
        return
    if len(data) > MAX_PACKAGE_FILE_BYTES:
        sc.uncached.add(n)
        return
    sc.budget -= len(data)
    sc.files[n] = data


def _zip_precheck(raw, res: ArtifactResult) -> bool:
    """The model path's end-record bound (_zip_cd_bound), before zipfile parses the directory. False = skip."""
    big = _zip_cd_bound(raw, False)
    raw.seek(0)
    if big:
        res.raise_to(UNCHECKED, big)
        return False
    return True


def _walk_archive(path: str, sc: _PkgScan, visit) -> None:
    """Call visit(name, size, read) for each regular member, under the member cap. Raises nothing."""
    res = sc.res
    try:
        with _open_regular(path) as raw:
            head = raw.read(8)
            raw.seek(0)
            if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                if not _zip_precheck(raw, res):
                    return
                with zipfile.ZipFile(raw) as zf:
                    infos = zf.infolist()
                    if len(infos) > MAX_PACKAGE_MEMBERS:
                        res.raise_to(UNCHECKED, f"archive has {len(infos)} members (cap {MAX_PACKAGE_MEMBERS}); "
                                                f"only the first {MAX_PACKAGE_MEMBERS} scanned")
                        infos = infos[:MAX_PACKAGE_MEMBERS]
                    for zi in infos:
                        _dl_tick("archive members", 16)
                        n = _norm_member(zi.filename)
                        if _odd_name(n):
                            sc.suspicious_names.add(n)
                        if zi.is_dir():
                            continue

                        def rd(k, zi=zi):
                            with zf.open(zi) as f:
                                return f.read(k)
                        visit(n, zi.file_size, rd)
                return
            if head[:2] == b"\x1f\x8b":
                stream = gzip.GzipFile(fileobj=raw)
            elif head[:3] == b"BZh":
                stream = bz2.BZ2File(raw)
            elif head[:6] == b"\xfd7zXZ\x00":
                stream = lzma.LZMAFile(raw)
            else:
                stream = raw
            with tarfile.open(fileobj=_CapReader(stream), mode="r|") as tf:
                seen = 0
                for ti in tf:
                    _dl_tick("archive members", 16)
                    seen += 1
                    if seen > MAX_PACKAGE_MEMBERS:
                        res.raise_to(UNCHECKED, f"archive has more than {MAX_PACKAGE_MEMBERS} members; "
                                                f"only the first {MAX_PACKAGE_MEMBERS} scanned")
                        break
                    n = _norm_member(ti.name)
                    if _odd_name(n):
                        sc.suspicious_names.add(n)
                    if not ti.isreg():
                        continue
                    visit(n, ti.size, lambda k, ti=ti: tf.extractfile(ti).read(k))
    except _PkgCap as e:
        res.raise_to(UNCHECKED, str(e))
    except (tarfile.TarError, zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, zlib.error,
            lzma.LZMAError, ValueError, NotImplementedError, RuntimeError, struct.error, OverflowError) as e:
        res.raise_to(UNCHECKED, f"archive unreadable ({type(e).__name__}: {e})")


def _odd_name(n: str) -> bool:
    return n.startswith("/") or ".." in n.split("/") or bool(re.match(r"^[A-Za-z]:", n))


_MAX_BFS_ROUNDS = 64


def _bfs(sc: _PkgScan, fetch) -> None:
    """Breadth-first over in-project files queued by what was already scanned. fetch(name) returns the
    bytes, False when there is no such file in the package, or None when it exists but cannot be read
    (already recorded). Capped by rounds and by `count_file`."""
    for _ in range(_MAX_BFS_ROUNDS):
        todo = [(n, v) for n, v in sorted(sc.pending.items()) if sc.done.get(n, 1 << 30) > v[2]]
        if not todo:
            return
        for n, (root, opened, reach) in todo:
            _dl_tick("package import chain", 64)
            sc.done[n] = reach
            data = fetch(n)
            if data is False:
                continue
            if not sc.count_file():
                return
            if data is not None:
                sc.py(n, data, root=root, opened=opened, reach=reach)
    sc.unchecked(f"import chain is deeper than {_MAX_BFS_ROUNDS} levels; rest not scanned")


def _scan_pkg_archive(path: str, sc: _PkgScan) -> None:
    """ONE pass over the archive (one cumulative decompression budget), then everything else in memory."""
    sc.members = set()
    _walk_archive(path, sc, lambda n, size, read: _visit_pass1(sc, n, size, read))

    def get(n: str):
        if n not in sc.members:
            return False
        if n in sc.files:
            return sc.files[n]
        sc.unchecked(f"{n}: not read (over the {MAX_PACKAGE_FILE_BYTES}-byte file cap or the "
                     f"{MAX_PACKAGE_READ_BYTES}-byte read budget)")
        return None
    names = sorted(sc.members)
    kinds = {n: _classify_member(n) for n in names}
    for n in names:                     # pyproject first: it adds search roots for everything else
        if kinds[n] == "pyproject" and (data := get(n)):
            sc.pyproject(n, data, os.path.dirname(n))
    for n in names:
        k = kinds[n]
        if k is None or k == "pyproject":
            continue
        data = get(n)
        if not data and data is not None:
            continue
        if data is None:
            continue
        if k == "setup":
            sc.done[n] = 0
            sc.py(n, data, root=os.path.dirname(n))
        elif k == "custom":
            sc.py(n, data, SUSPICIOUS, "ships a sitecustomize/usercustomize that runs at every interpreter start")
        else:
            sc.pth(n, data)
    for n in names:
        broot = sc.backend_root(n)
        if broot is not None and n not in sc.done:
            sc.done[n] = 0
            data = get(n)
            if data is not None and sc.count_file():
                sc.py(n, data, root=broot)
    _bfs(sc, get)
    for n in sorted(sc.suspicious_names)[:5]:
        sc.res.raise_to(SUSPICIOUS, f"member name {n!r} is absolute or contains '..' (an installer may honour it)")


def _scan_pkg_dir(root: str, sc: _PkgScan, deep: bool) -> None:
    def read_file(rel: str) -> bytes | None:
        full = os.path.join(root, rel)
        try:
            st = os.lstat(full)
        except OSError as e:
            sc.unchecked(f"{rel}: unreadable ({type(e).__name__})")
            return None
        if not stat.S_ISREG(st.st_mode):
            sc.unchecked(f"{rel}: not a regular file (symlinks are not followed)")
            return None

        def rd(k):
            with _open_regular(full, follow=False) as f:
                return f.read(k)
        return sc.take(rel, st.st_size, rd)

    try:
        names = sorted(os.listdir(root))
    except OSError as e:
        sc.unchecked(f"directory unreadable ({type(e).__name__})")
        return
    if len(names) > _MAX_DIR_ENTRIES:
        sc.unchecked(f"directory has {len(names)} entries (cap {_MAX_DIR_ENTRIES}); top level partly scanned")
        names = names[:_MAX_DIR_ENTRIES]
    customs = []
    for nm in names:
        kind = _classify_member(nm)
        if kind in ("setup", "pyproject", "pth"):
            data = read_file(nm)
            if data is None:
                continue
            if kind == "setup":
                sc.done[nm] = 0
                sc.py(nm, data, root="")
            elif kind == "pth":
                sc.pth(nm, data)
            else:
                sc.pyproject(nm, data, "")
        elif kind == "custom":
            customs.append(nm)
    if deep:
        seen = 0
        for dp, dns, fns in os.walk(root, followlinks=False):
            _dl_tick("package directory walk", 16)
            dns[:] = sorted(d for d in dns if d not in (".git", "node_modules"))
            for fn in fns:
                seen += 1
                if fn in _CUSTOMIZE and dp != root:
                    customs.append(os.path.relpath(os.path.join(dp, fn), root))
            seen += len(dns)
            if seen > _MAX_DIR_ENTRIES:
                sc.unchecked(f"stopped looking for sitecustomize after {_MAX_DIR_ENTRIES} entries")
                break
    for rel in customs:
        data = read_file(rel)
        if data is not None:
            sc.py(rel, data, SUSPICIOUS, "ships a sitecustomize/usercustomize that runs at every interpreter start")
    rr = os.path.realpath(root)

    def inside(p: str) -> bool:
        real = os.path.realpath(p)
        return real == rr or real.startswith(rr + os.sep)
    for b, broot in dict.fromkeys(sc.backend):
        base = os.path.join(root, b) if b else root
        if not inside(base):
            sc.res.raise_to(SUSPICIOUS, f"backend-path {b!r} resolves outside the project")
            continue
        for dp, dns, fns in os.walk(base, followlinks=False):
            _dl_tick("package backend walk", 16)
            dns[:] = sorted(d for d in dns if d != ".git")
            for fn in sorted(fns):
                if not fn.endswith(".py"):
                    continue
                rel = os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/")
                if rel in sc.done:
                    continue
                if not sc.count_file():
                    break
                sc.done[rel] = 0
                data = read_file(rel)
                if data is not None:
                    sc.py(rel, data, root=broot)
    def fetch(n: str):
        full = os.path.join(root, n)
        if not os.path.lexists(full) or not inside(full):
            return False
        return read_file(n)
    _bfs(sc, fetch)


def scan_package(path: str, *, _deep: bool = True, deadline: float | None = None) -> ArtifactResult:
    """Scan an sdist (.tar.gz/.tar), wheel/zip, or project directory: setup.py, the modules it
    imports and files it exec()s (one level), the in-tree build backend named by pyproject.toml,
    `.pth` import lines, sitecustomize/usercustomize. Static only; bounded by member count, bytes per
    file, total bytes read and decompressed size. Never raises. `deadline`: see _Scope (ast.parse of
    one file is not interruptible; it is bounded by MAX_PACKAGE_FILE_BYTES)."""
    path = os.fspath(path)
    res = ArtifactResult(path=path, kind="package")
    sc = _PkgScan(res)
    with _Scope(deadline) as dsc:
        try:
            _dl_check("not started")
            if os.path.isdir(path):
                _scan_pkg_dir(path, sc, _deep)
            else:
                _scan_pkg_archive(path, sc)
        except _DeadlineHit:
            pass   # partial: every finding so far is in res
        except Exception as e:   # a scanner bug must not read as clean
            res.error = f"{type(e).__name__}: {e}"
            res.raise_to(UNCHECKED, f"package scan failed ({res.error})")
        try:
            sc.finish()   # judges only what was parsed: still right on a partial scan
        except Exception as e:
            res.error = res.error or f"{type(e).__name__}: {e}"
            res.raise_to(UNCHECKED, f"package scan failed ({type(e).__name__})")
        dsc.floor(res)
    return res

_PKG_ARCHIVE_EXTS = (".whl", ".zip", ".egg", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
_PKG_DIR_TRIGGERS = frozenset({"setup.py", "pyproject.toml"}) | _CUSTOMIZE


def _package_tree_hook(dirpath: str, dirnames: list, filenames: list) -> list:
    if any(f in _PKG_DIR_TRIGGERS or f.endswith(".pth") for f in filenames):
        r = scan_package(dirpath, _deep=False)
        if r.verdict != CLEAN or r.reasons:
            return [r]
    return []


def _package_file_hook(fp: str) -> list:
    if fp.lower().endswith(_PKG_ARCHIVE_EXTS):
        r = scan_package(fp)
        if r.verdict != CLEAN or r.reasons:
            return [r]
    return []


# ---- native binaries --------------------------------------------------------------------
_MACHO_MAGICS = frozenset({b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"})
_MAX_FAT_ARCHS = 30   # a Java class has major version >= 45 in the same four bytes


def _native_format(head: bytes, size: int | None = None) -> str | None:
    """Sniff ELF / PE / Mach-O (thin and fat). head = first >= 16 bytes (>= 1 KiB for fat and PE checks)."""
    if head[:4] == b"\x7fELF":
        return "ELF"
    if head[:4] in _MACHO_MAGICS:
        return "Mach-O"
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        n = struct.unpack(">I", head[4:8])[0] if len(head) >= 8 else 0
        if 1 <= n <= _MAX_FAT_ARCHS:
            ent = 20 if head[3] == 0xBE else 32
            if len(head) >= 8 + ent and (size is None or size >= 8 + ent * n):
                off = struct.unpack(">I", head[16:20])[0] if ent == 20 else struct.unpack(">Q", head[16:24])[0]
                if off >= 8 + ent * n and (size is None or off < size):
                    return "Mach-O (fat)"
        return None
    if head[:2] == b"MZ" and len(head) >= 0x40:
        lf = struct.unpack("<I", head[0x3C:0x40])[0]
        if lf + 4 <= len(head) and head[lf:lf + 4] == b"PE\0\0":
            return "PE"
    return None


def _git_ancestor(path: str) -> str | None:
    """The nearest ancestor of `path` that has a .git entry, unless `path` is inside .git itself."""
    cur = os.path.dirname(os.path.realpath(path))
    parts = []
    while True:
        if os.path.lexists(os.path.join(cur, ".git")):
            return None if ".git" in parts else cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        parts.append(os.path.basename(cur))
        cur = parent


MAX_GIT_INDEX_BYTES = 8 * 1024 * 1024
MAX_GIT_INDEX_ENTRIES = 200_000
MAX_TRACKED_HASH_BYTES = 64 * 1024 * 1024
_index_cache: dict = {}


def _git_dir_of(top: str) -> str | None:
    g = os.path.join(top, ".git")
    if os.path.isdir(g):
        return g
    try:
        with _open_regular(g) as f:
            line = f.read(4096).decode("utf-8", "replace").strip()
    except OSError:
        return None
    if not line.startswith("gitdir:"):
        return None
    p = line[len("gitdir:"):].strip()
    p = p if os.path.isabs(p) else os.path.join(top, p)
    return p if os.path.isdir(p) else None


def _sha1_chunked(*parts) -> bytes:
    h = hashlib.sha1()
    for part in parts:
        mv = memoryview(part)
        for i in range(0, len(mv), 4 << 20):
            _dl_check("hashing")
            h.update(mv[i:i + (4 << 20)])
    return h.digest()


def _read_git_index(path: str):
    """Parse a DIRC v2/v3 index -> ({name bytes: (sha1 bytes, size)}, None) or (None, why). Bounded."""
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return None, "index is not a regular file"
        if st.st_size > MAX_GIT_INDEX_BYTES:
            return None, f"index larger than {MAX_GIT_INDEX_BYTES} bytes"
        key = (path, st.st_mtime_ns, st.st_size)
        got = _index_cache.get("k")
        if got and got[0] == key:
            return got[1], None
        with _open_regular(path) as f:
            data = f.read(MAX_GIT_INDEX_BYTES + 1)
    except OSError as e:
        return None, f"index unreadable ({type(e).__name__})"
    if len(data) > MAX_GIT_INDEX_BYTES or len(data) < 32 or data[:4] != b"DIRC":
        return None, "not a git index"
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3):
        return None, f"git index version {version} is not supported"
    if count > MAX_GIT_INDEX_ENTRIES:
        return None, f"git index has {count} entries (cap {MAX_GIT_INDEX_ENTRIES})"
    if _sha1_chunked(data[:-20]) != data[-20:]:
        return None, "git index checksum mismatch"
    end, pos, entries = len(data) - 20, 12, {}
    for k in range(count):
        if not k & 1023:
            _dl_tick("git index", 1024)
        if pos + 62 > end:
            return None, "git index truncated"
        flags = struct.unpack(">H", data[pos + 60:pos + 62])[0]
        base = 62
        if version == 3 and flags & 0x4000:
            base = 64
        nlen = flags & 0xFFF
        if nlen == 0xFFF:
            z = data.find(b"\0", pos + base, end)
            if z < 0:
                return None, "git index truncated"
            nlen = z - pos - base
        name = data[pos + base:pos + base + nlen]
        if pos + base + nlen >= end or data[pos + base + nlen:pos + base + nlen + 1] != b"\0":
            return None, "git index entry is malformed"
        if (flags >> 12) & 3 == 0:
            entries[name] = (data[pos + 40:pos + 60], struct.unpack(">I", data[pos + 36:pos + 40])[0])
        pos += (base + nlen + 8) & ~7
    _index_cache.clear()
    _index_cache["k"] = (key, entries)
    return entries, None


def _git_tracked(real: str, top: str, size: int) -> tuple[bool, str]:
    """Is `real` byte-identical to the blob the repo at `top` has staged for it? (git is never run)"""
    gd = _git_dir_of(top)
    if gd is None:
        return False, f".git at {top} has no resolvable git dir"
    entries, why = _read_git_index(os.path.join(gd, "index"))
    if entries is None:
        return False, why
    rel = os.path.relpath(real, top).replace(os.sep, "/").encode("utf-8", "surrogateescape")
    ent = entries.get(rel)
    if ent is None:
        return False, "file is not in the repo's index"
    if size > MAX_TRACKED_HASH_BYTES:
        return False, f"file larger than {MAX_TRACKED_HASH_BYTES} bytes cannot be verified against the index"
    try:
        with _open_regular(real) as f:
            data = _read_capped(f, MAX_TRACKED_HASH_BYTES + 1)
    except OSError as e:
        return False, f"unreadable ({type(e).__name__})"
    if len(data) > MAX_TRACKED_HASH_BYTES or _sha1_chunked(b"blob %d\0" % len(data), data) != ent[0]:
        return False, "file differs from the blob in the repo's index"
    return True, ""


def scan_native(path: str, *, deadline: float | None = None) -> ArtifactResult:
    """ELF/PE/Mach-O magic sniff. CLEAN only when a git repo's index (parsed, git never run) lists
    the file and its blob sha1 matches; anything else is SUSPICIOUS "unverifiable native code".
    `deadline`: see _Scope."""
    path = os.fspath(path)
    res = ArtifactResult(path=path, kind="other")
    with _Scope(deadline) as dsc:
        try:
            _dl_check("not started")
            _scan_native(path, res)
        except _DeadlineHit:
            pass
        except Exception as e:   # noqa: BLE001
            res.error = f"{type(e).__name__}: {e}"
            res.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
        dsc.floor(res)
    return res


def _scan_native(path: str, res: ArtifactResult) -> None:
    try:
        with _open_regular(path) as f:
            head = f.read(1024)
        size = os.stat(path).st_size
        fmt = _native_format(head, size)
        if fmt is None:
            return
        res.kind = "native"
        real = os.path.realpath(path)
        top = _git_ancestor(real)
        ok, why = (False, "no .git ancestor") if top is None else _git_tracked(real, top, size)
        if ok:
            res.reasons.append(f"tracked by repo at {top}")
        else:
            res.raise_to(SUSPICIOUS, f"unverifiable native code ({fmt}): {why}")
    except OSError as e:
        res.error = f"{type(e).__name__}: {e}"
        res.raise_to(UNCHECKED, f"unreadable ({res.error})")


def _h_native(c: _Ctx) -> ArtifactResult:
    if c.layers == 0 and os.path.isfile(c.name):
        return scan_native(c.name)
    res = ArtifactResult(path=c.name, kind="native")
    res.raise_to(SUSPICIOUS, "unverifiable native code (inside a compression layer or not on disk)")
    return res


_HANDLERS["native"] = _h_native
_SNIFF_RULES.insert(next(i for i, (k, _) in enumerate(_SNIFF_RULES) if k == "pyc"),
                    ("native", lambda h, e, d: _native_format(d[:1024] if d is not None else h,
                                                              len(d) if d is not None else None) is not None))


# ---- install provenance -----------------------------------------------------------------
_PYPI_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_INDEX_OPTS = frozenset({"-i", "--index-url", "--extra-index-url", "--default-index", "--index"})
_LINK_OPTS = frozenset({"-f", "--find-links"})
_REQ_OPTS = frozenset({"-r", "--requirement", "-c", "--constraint", "--constraints"})
_EDIT_OPTS = frozenset({"-e", "--editable"})
_VALUE_OPTS = frozenset({
    "-t", "--target", "--prefix", "--root", "--python", "--proxy", "--cache-dir",
    "--platform", "--abi", "--python-version", "--implementation", "--src", "--upgrade-strategy",
    "--install-option", "--global-option", "-C", "--config-settings", "--only-binary", "--no-binary",
    "--progress-bar", "--log", "--retries", "--timeout", "--exists-action", "--cert", "--client-cert",
    "--trusted-host", "--report", "--root-user-action", "--use-feature", "--use-deprecated",
    "--index-strategy", "--keyring-provider", "--resolution", "--prerelease", "--python-platform",
    "--override", "--refresh-package", "--reinstall-package", "--upgrade-package",
    "-p", "--spec", "--suffix", "--pip-args", "--preview-features", "--exclude-newer", "--link-mode",
    "--config-file", "--directory", "--project", "--cwd", "--color", "--allow-insecure-host", "--with",
    "--group", "--extra", "--optional", "--tag", "--branch", "--rev",
})
_ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".zip", ".whl", ".tar", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".egg")
_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
_ENV_INDEX = {"PIP_INDEX_URL": "index", "PIP_EXTRA_INDEX_URL": "index", "UV_INDEX_URL": "index",
              "UV_EXTRA_INDEX_URL": "index", "UV_DEFAULT_INDEX": "index", "PIP_FIND_LINKS": "link"}
_MAX_REQ_BYTES = 1024 * 1024
_MAX_REQ_DEPTH = 3
_MAX_REQ_FILES = 16


def _url_host(url: str):
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url)
        return u, (u.hostname or "").lower()
    except ValueError:
        return None, ""


def _in_git_tree(p: str) -> bool:
    """A `.git` entry exists on `p` or an ancestor of it (p itself need not exist). Git is never run."""
    cur = os.path.realpath(p)
    while True:
        if os.path.lexists(os.path.join(cur, ".git")):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def _prov_index(value: str, link: bool, cwd: str, out: list) -> None:
    value = value.strip()
    u, host = _url_host(value)
    if u is None:
        out.append(f"unparseable index URL {value[:60]!r}")
        return
    has_scheme = bool(u.scheme) and (bool(u.netloc) or u.scheme == "file")
    if link and (not has_scheme or u.scheme == "file"):
        local = u.path if u.scheme == "file" else value
        if not _in_git_tree(os.path.join(cwd, os.path.expanduser(local))):
            out.append(f"local --find-links {local[:80]!r} is not inside a git-tracked tree")
        return
    if "@" in u.netloc:
        out.append("credentials embedded in an index URL")
    if u.scheme == "http" and not link:
        out.append(f"package index {host or value[:60]!r} is read over plaintext http")
    if host not in _PYPI_HOSTS:
        out.append(f"package index {host or value[:60]!r} is not pypi.org")


def _prov_requirement(arg: str, cwd: str, out: list) -> None:
    if not arg:
        return
    low = arg.lower()
    if low.startswith(_VCS_PREFIXES) or "://" in arg:
        out.append(f"requirement {arg[:80]!r} is a URL/VCS source, not a PyPI package")
        return
    path_like = arg.startswith((".", "/", "~", os.sep)) or "/" in arg.split(";")[0].split("==")[0] or os.sep in arg
    if low.endswith(_ARCHIVE_SUFFIXES):
        out.append(f"requirement {arg[:80]!r} is a local archive")
        return
    if path_like:
        full = os.path.normpath(os.path.join(cwd, os.path.expanduser(arg)))
        if os.path.isdir(full) and not _in_git_tree(full):
            out.append(f"local directory {arg[:80]!r} is not inside a git-tracked tree")


def _prov_tokens(toks: list, cwd: str, out: list, depth: int, seen: set, flags_only: bool = False) -> None:
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        i += 1
        if t == "--":
            if not flags_only:
                for rest in toks[i:]:
                    _prov_requirement(rest, cwd, out)
            return
        if not t.startswith("-") or t == "-":
            if not flags_only:
                _prov_requirement(t, cwd, out)
            continue
        opt, val = t, None
        if t.startswith("--") and "=" in t:
            opt, _, val = t.partition("=")
        elif not t.startswith("--") and len(t) > 2 and t[:2] in ("-i", "-f", "-r", "-e", "-c", "-t", "-C", "-p"):
            opt, val = t[:2], t[2:]
        if (opt in _INDEX_OPTS | _LINK_OPTS | _REQ_OPTS | _EDIT_OPTS | _VALUE_OPTS) and val is None:
            if i >= n:
                continue
            val = toks[i]
            i += 1
        if val is None:
            continue
        if opt in _INDEX_OPTS:
            if opt == "--index" and re.match(r"^[\w.-]+=\S+://", val):
                val = val.split("=", 1)[1]   # uv: `--index name=URL`
            _prov_index(val, False, cwd, out)
        elif opt in _LINK_OPTS:
            _prov_index(val, True, cwd, out)
        elif opt in _EDIT_OPTS:
            if not flags_only:
                _prov_requirement(val, cwd, out)
        elif opt in _REQ_OPTS:
            _prov_reqfile(val, cwd, out, depth, seen)
        elif opt == "--pip-args":
            import shlex
            try:
                _prov_tokens(shlex.split(val), cwd, out, depth, seen)
            except ValueError:
                pass


def _prov_reqfile(name: str, cwd: str, out: list, depth: int, seen: set) -> None:
    if "://" in name:
        out.append(f"requirements file {name[:80]!r} is fetched from a URL")
        return
    full = os.path.normpath(os.path.join(cwd, os.path.expanduser(name)))
    if depth >= _MAX_REQ_DEPTH or full in seen or len(seen) >= _MAX_REQ_FILES:
        return
    seen.add(full)
    try:
        st = os.stat(full)
        if not stat.S_ISREG(st.st_mode):
            out.append(f"requirements file {name[:80]!r} is not a regular file (pip would read a pipe or device)")
            return
        with _open_regular(full) as f:
            data = f.read(_MAX_REQ_BYTES + 1)
    except FileNotFoundError:
        out.append(f"requirements file {name[:80]!r} does not exist here (cannot be checked)")
        return
    except OSError:
        out.append(f"requirements file {name[:80]!r} is unreadable (cannot be checked)")
        return
    if len(data) > _MAX_REQ_BYTES:
        out.append(f"requirements file {name[:80]!r} is larger than {_MAX_REQ_BYTES} bytes; not fully read")
        data = data[:_MAX_REQ_BYTES]
    import shlex
    text = data.decode("utf-8", "replace").replace("\\\r\n", "").replace("\\\n", "")
    for line in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = line.split()
        # option values and the requirement itself; `pkg --hash=...` keeps only the requirement
        _prov_tokens([t for t in toks if not t.startswith("--hash")], cwd, out, depth + 1, seen)


def _python_module_args(rest: list):
    """`python [flags] -m MOD args...` -> (MOD, args) or None (`-c`, a script, no -m)."""
    i = 0
    while i < len(rest):
        t = rest[i]
        if t == "-m":
            return (rest[i + 1], rest[i + 2:]) if i + 1 < len(rest) else None
        if t in ("-W", "-X", "--check-hash-based-pycs"):
            i += 2
            continue
        if t == "-c" or not t.startswith("-"):
            return None
        if not t.startswith("--") and t.endswith("m") and len(t) > 2:   # a cluster such as -Im
            return (rest[i + 1], rest[i + 2:]) if i + 1 < len(rest) else None
        i += 1
    return None


def _first_positional(toks: list):
    for i, t in enumerate(toks):
        if not t.startswith("-"):
            return i
    return None


def install_provenance(argv: list, cwd: str) -> list[str]:
    """Reasons (empty = no signal) why one `pip|pip3|python -m pip|uv pip|uv tool|uv add|uvx|pipx`
    install argv installs from somewhere other than PyPI. Never runs git or pip; reads only
    requirements/constraints files, bounded."""
    toks = [str(t) for t in argv]
    cwd = cwd or os.getcwd()
    out: list = []
    env_reasons: list = []
    while toks and (toks[0] in ("sudo", "env", "command", "exec", "time", "nohup") or
                    re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0])):
        t = toks.pop(0)
        if "=" in t and t.split("=", 1)[0] in _ENV_INDEX:
            k, v = t.split("=", 1)
            for piece in v.split():
                _prov_index(piece, _ENV_INDEX[k] == "link", cwd, env_reasons)
    if not toks:
        return []
    prog = os.path.basename(toks[0]).lower()
    rest = toks[1:]
    if re.match(r"^(?:python|pypy|py)[\d.]*$", prog):
        m = _python_module_args(rest)
        if m is None:
            return []
        prog, rest = os.path.basename(m[0]).lower(), m[1]
    before: list = []
    if re.match(r"^pip[\d.]*$", prog):
        sub = "install"
    elif prog == "pipx":
        sub = next((t for t in rest if t in ("install", "run", "inject")), None)
    elif prog == "uvx":
        before, rest, sub = [], rest, ""
    elif prog == "uv":
        p0 = _first_positional(rest)
        if p0 is None:
            return []
        before = rest[:p0]
        head = rest[p0]
        rest = rest[p0 + 1:]
        if head == "pip":
            sub = "install"
        elif head == "tool":
            sub = next((t for t in rest if t in ("install", "run")), None)
        elif head == "add":
            sub = ""
        else:
            return []
    else:
        return []
    if sub is None:
        return []
    if sub:
        if sub not in rest:
            return []
        idx = rest.index(sub)
        before, rest = before + rest[:idx], rest[idx + 1:]
    _prov_tokens(before, cwd, out, 0, set(), flags_only=True)
    _prov_tokens(rest, cwd, out, 0, set())
    return list(dict.fromkeys(env_reasons + out))

# Task 4 (.git) and Task 5 (packages) add callables here: hook(dirpath, dirnames, filenames)
# -> list[ArtifactResult]; they may prune dirnames in place.
_TREE_HOOKS: list = [_git_tree_hook, _package_tree_hook]


_MAX_FILES: contextvars.ContextVar = contextvars.ContextVar("artifact_scanner_max_files", default=None)


def scan_path(path: str, *, deadline: float | None = None,
              max_files: int | None = 50_000) -> list[ArtifactResult]:
    """Scan a file, or walk a directory. Files that are recognised as nothing and CLEAN are
    left out of the list; anything with a worse verdict is always kept. Symlinks are never followed out
    of the root; .git is skipped here. `deadline` (see _Scope) covers the whole walk: results made before
    it are kept, each cut-short scan is floored itself, and one UNCHECKED "scan deadline reached" entry
    for `path` marks the unscanned remainder. `max_files` bounds the walk (None = unbounded): once that
    many files were visited, one UNCHECKED "walk bound reached (<n> files)" entry is appended and the
    walk stops. Never raises for bad input."""
    path = os.fspath(path)
    results: list[ArtifactResult] = []
    with _Scope(deadline) as dsc:
        try:
            _dl_check("not started")
            tok = _MAX_FILES.set(max_files)
            try:
                _scan_path(path, results)
            finally:
                _MAX_FILES.reset(tok)
        except _DeadlineHit:
            pass
        except Exception as e:   # noqa: BLE001 — the results found so far are kept next to the error entry
            r = ArtifactResult(path=path, kind="other", error=f"{type(e).__name__}: {e}")
            r.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
            results.append(r)
        if dsc.hit():
            r = ArtifactResult(path=path, kind="other")
            dsc.floor(r)
            results.append(r)
    return results


def _contained(results: list, path: str, fn) -> None:
    """One file's (or hook's) unexpected exception is that item's UNCHECKED; the walk goes on."""
    try:
        fn()
    except Exception as e:   # noqa: BLE001
        r = ArtifactResult(path=path, kind="other", error=f"{type(e).__name__}: {e}")
        r.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
        results.append(r)


def _scan_path(path: str, results: list) -> None:
    if not os.path.isdir(path):
        results.append(scan_file(path))
        results.extend(_package_file_hook(path))
        return
    root = os.path.realpath(path)
    max_files = _MAX_FILES.get()
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        _dl_check("directory walk")
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for hook in _TREE_HOOKS:
            _contained(results, dirpath, lambda: results.extend(hook(dirpath, dirnames, filenames)))
        for fn in sorted(filenames):
            _dl_check("directory walk")
            if max_files is not None and seen >= max_files:
                r = ArtifactResult(path=path, kind="other")
                r.raise_to(UNCHECKED, f"walk bound reached ({max_files} files)")
                results.append(r)
                return
            seen += 1
            fp = os.path.join(dirpath, fn)
            if os.path.islink(fp):
                real = os.path.realpath(fp)
                if real != root and not real.startswith(root + os.sep):
                    continue

            def one(fp=fp):
                r = scan_file(fp)
                if not (r.kind == "other" and r.verdict == CLEAN):
                    results.append(r)
                results.extend(_package_file_hook(fp))
            _contained(results, fp, one)


def _never_raises(kind: str, many: bool = False):
    """Public entries never raise: an unexpected exception in one scan is that item's UNCHECKED "scanner error"."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **k):
            try:
                return fn(*a, **k)
            except Exception as e:   # noqa: BLE001 — BaseException (_DeadlineHit) is never swallowed here
                first = a[0] if a else None
                path = os.fspath(first) if isinstance(first, (str, os.PathLike)) else str(k.get("name", "<input>"))
                r = ArtifactResult(path=path, kind=kind, error=f"{type(e).__name__}: {e}")
                r.raise_to(UNCHECKED, f"scanner error ({type(e).__name__})")
                return [r] if many else r
        wrapper.__kwdefaults__ = fn.__kwdefaults__   # shared dict: tests and callers still see/patch the real defaults
        return wrapper
    return deco


scan_pickle_bytes = _never_raises("pickle")(scan_pickle_bytes)
scan_pyc = _never_raises("pyc")(scan_pyc)
scan_file = _never_raises("other")(scan_file)
scan_bytes = _never_raises("other")(scan_bytes)
_scan_handle = _never_raises("other")(_scan_handle)
scan_git_dir = _never_raises("git")(scan_git_dir)
scan_package = _never_raises("package")(scan_package)
scan_native = _never_raises("native")(scan_native)
scan_path = _never_raises("other", many=True)(scan_path)

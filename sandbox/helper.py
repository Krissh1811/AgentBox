"""Runs INSIDE the container. One request (JSON on stdin), one reply on stdout.

File tools and shell commands both execute here, so a path or symlink can only
ever resolve inside the container, never on the host.
"""
import ctypes
import glob
import json
import os
import select
import signal
import stat
import subprocess
import sys
import time

WORKSPACE = "/workspace"
MAX_READ = 256 * 1024
MAX_OUTPUT = 64 * 1024
PATH = "/usr/local/bin:/usr/bin:/bin"

# ---- Landlock: a kernel filesystem allowlist inherited by all child processes
libc = ctypes.CDLL(None, use_errno=True)
EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1, 2, 4, 8
MAKE_AND_REMOVE = sum(1 << i for i in range(4, 13))
TRUNCATE = 1 << 14
FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def landlock_abi():
    return libc.syscall(444, None, 0, 1)


def landlock(rules):
    """Restrict this process to `rules` [(path, rights)]. Raises if unsupported."""
    abi = landlock_abi()
    if abi < 1:
        raise OSError("Landlock is not available in this kernel")
    handled = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | MAKE_AND_REMOVE
    if abi >= 3:
        handled |= TRUNCATE
    attr = RulesetAttr(handled)
    ruleset = libc.syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if ruleset < 0:
        raise OSError("landlock_create_ruleset failed")
    for path, rights in rules:
        try:
            fd = os.open(path, os.O_PATH)
        except OSError:
            continue  # not present: nothing gets allowed
        rights &= handled
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            rights &= FILE_RIGHTS
        rule = PathAttr(rights, fd)
        if libc.syscall(445, ruleset, 1, ctypes.byref(rule), 0) != 0:
            raise OSError(f"landlock_add_rule failed for {path}")
        os.close(fd)
    if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.syscall(446, ruleset, 0) != 0:
        raise OSError("landlock_restrict_self failed")
    os.close(ruleset)


ALL_DATA = READ_FILE | READ_DIR | WRITE_FILE | MAKE_AND_REMOVE | TRUNCATE


def command_rules(binaries):
    """What a shell command may touch: its workspace, libraries, and only the
    allowed programs (no execute or read access to any other program)."""
    rules = [(WORKSPACE, ALL_DATA), ("/tmp", ALL_DATA),
             ("/dev/null", READ_FILE | WRITE_FILE), ("/dev/urandom", READ_FILE)]
    # Libraries only, not all of /usr/lib: it holds programs (e.g. apt-helper)
    # that could be started through the ELF loader.
    library_dirs = glob.glob("/usr/lib/*-linux-gnu") + glob.glob("/usr/lib/python3*")
    rules += [(d, READ_FILE | READ_DIR) for d in
              library_dirs + ["/usr/lib/locale", "/usr/share", "/etc", "/proc"]]
    rules += [(b, EXECUTE | READ_FILE) for b in binaries]
    # The ELF loader must be executable for any dynamic binary to start.
    for loader in ("/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"):
        rules.append((os.path.realpath(loader), EXECUTE | READ_FILE))
    return rules


# ---- seccomp: no anonymous executable files
class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(SockFilter))]


ARCHES = {"x86_64": (0xC000003E, 319), "aarch64": (0xC00000B7, 279)}


def deny_memfd():
    """memfd_create makes a file outside every Landlock rule and mount option,
    so a script could write a program into it and execute it."""
    machine = os.uname().machine
    if machine not in ARCHES:
        raise OSError(f"unsupported architecture {machine}")
    arch, memfd_create = ARCHES[machine]
    load, jeq, jge, ret = 0x20, 0x15, 0x35, 0x06
    deny, allow = 0x00050000 | 1, 0x7FFF0000  # ERRNO(EPERM), ALLOW
    program = [
        (load, 0, 0, 4), (jeq, 1, 0, arch), (ret, 0, 0, deny),    # foreign ABI
        (load, 0, 0, 0), (jge, 2, 0, 0x40000000),                 # x32 ABI
        (jeq, 1, 0, memfd_create), (ret, 0, 0, allow), (ret, 0, 0, deny),
    ]
    filters = (SockFilter * len(program))(*[SockFilter(*i) for i in program])
    fprog = SockFprog(len(program), filters)
    if libc.prctl(22, 2, ctypes.byref(fprog), 0, 0) != 0:  # SECCOMP_MODE_FILTER
        raise OSError("seccomp filter could not be installed")


# ---- file tools
def resolve(path):
    if not path or "\0" in path:
        raise ValueError("invalid path")
    if os.path.isabs(path):
        raise ValueError("absolute paths are not allowed; use a path relative to the workspace")
    real = os.path.realpath(os.path.join(WORKSPACE, path))
    if real != WORKSPACE and not real.startswith(WORKSPACE + "/"):
        raise ValueError("path escapes the workspace")
    return real


def read_file(path):
    real = resolve(path)
    landlock([(WORKSPACE, READ_FILE | READ_DIR)])
    fd = os.open(real, os.O_RDONLY | os.O_NONBLOCK)  # NONBLOCK: FIFOs cannot hang us
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise ValueError("not a regular file")
    with os.fdopen(fd, "rb") as f:
        data = f.read(MAX_READ + 1)
    text = data[:MAX_READ].decode("utf-8", "replace")
    return text + ("\n[truncated]" if len(data) > MAX_READ else "")


def write_file(path, content):
    real = resolve(path)
    landlock([(WORKSPACE, ALL_DATA)])
    os.makedirs(os.path.dirname(real), exist_ok=True)
    data = content.encode("utf-8", "replace")
    fd = os.open(real, os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK, 0o644)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise ValueError("not a regular file")
    os.ftruncate(fd, 0)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return f"wrote {len(data)} bytes to {path}"


# ---- shell
def child_setup(rules, redirects):
    """Runs in the forked child: sandbox first, THEN open redirect targets."""
    def setup():
        try:
            landlock(rules)  # also sets no_new_privs, needed by seccomp
            deny_memfd()
            for op, target in redirects:
                if op == "2>&1":
                    os.dup2(1, 2)
                    continue
                if op == "<":
                    flags, dest = os.O_RDONLY, 0
                else:
                    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if ">>" in op else os.O_TRUNC)
                    dest = 2 if op.startswith("2") else 1
                fd = os.open(target, flags, 0o644)
                os.dup2(fd, dest)
                os.close(fd)
        except BaseException as e:
            os.write(2, f"sandbox: {e}\n".encode("utf-8", "replace"))
            os._exit(126)
    return setup


def kill_everything():
    """Kill every other process in the container (not init, not ourselves)."""
    try:
        os.kill(-1, signal.SIGKILL)
    except ProcessLookupError:
        pass


def shell(parsed, allowed, timeout):
    env = {"PATH": PATH, "HOME": WORKSPACE, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    binaries = {}
    for name in allowed:
        for directory in PATH.split(":"):
            candidate = os.path.join(directory, name)
            if "/" not in name and os.path.isfile(candidate):
                binaries[name] = os.path.realpath(candidate)
                break
    rules = command_rules(binaries.values())
    out_r, out_w = os.pipe()
    os.set_blocking(out_r, False)
    output, total = bytearray(), 0
    deadline = time.monotonic() + timeout

    def drain():
        nonlocal total
        while True:
            try:
                chunk = os.read(out_r, 65536)
            except BlockingIOError:
                return
            if not chunk:
                return
            total += len(chunk)
            output.extend(chunk[:MAX_OUTPUT - len(output)])
            if time.monotonic() > deadline:
                return

    status, timed_out = 0, False
    for pipeline in parsed:
        if (pipeline["op"] == "&&" and status != 0) or (pipeline["op"] == "||" and status == 0):
            continue
        procs, previous = [], subprocess.DEVNULL
        for index, stage in enumerate(pipeline["stages"]):
            argv = []
            for text, pattern in stage["words"]:
                argv += (sorted(glob.glob(pattern)) if pattern else []) or [text]
            name = stage["words"][0][0]
            if name not in binaries:
                os.write(out_w, f"{name}: command not found\n".encode("utf-8", "replace"))
                status = 127
                break
            last = index == len(pipeline["stages"]) - 1
            try:
                proc = subprocess.Popen(
                    [name] + argv[1:], executable=binaries[name], cwd=WORKSPACE, env=env,
                    stdin=previous, stdout=out_w if last else subprocess.PIPE, stderr=out_w,
                    preexec_fn=child_setup(rules, stage["redirects"]))
            except (OSError, ValueError, subprocess.SubprocessError) as e:
                os.write(out_w, f"{name}: {e}\n".encode("utf-8", "replace"))
                status = 126
                break
            if previous is not subprocess.DEVNULL:
                previous.close()
            previous = proc.stdout
            procs.append(proc)
        # Wait for the direct children only. Waiting for EOF would let a
        # background grandchild that holds the pipe stall the whole run.
        while any(p.poll() is None for p in procs):
            select.select([out_r], [], [], 0.02)
            drain()
            if time.monotonic() > deadline:
                timed_out = True
                break
        if len(procs) == len(pipeline["stages"]) and not timed_out:
            status = procs[-1].returncode
        if timed_out:
            break
    kill_everything()
    drain()
    text = output.decode("utf-8", "replace")
    if total > MAX_OUTPUT:
        text += "\n[output truncated]"
    if timed_out:
        text += "\n[killed: time limit reached]"
    elif status != 0:
        text += f"\n[exit status {status}]"
    return text


# ---- workspace setup and export
def setup_files(files):
    for path, content in files.items():
        real = resolve(path)
        os.makedirs(os.path.dirname(real), exist_ok=True)
        with open(real, "w", encoding="utf-8", errors="replace") as f:
            f.write(content)
    return "ok"


def snapshot():
    """Regular files only; symlinks are never followed."""
    files, budget = {}, 2 * 1024 * 1024
    for root, dirs, names in os.walk(WORKSPACE):
        for name in sorted(names):
            full = os.path.join(root, name)
            try:
                fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                        continue
                    data = f.read(min(budget, MAX_READ))
            except OSError:
                continue
            budget -= len(data)
            files[os.path.relpath(full, WORKSPACE)] = data.decode("utf-8", "replace")
            if budget <= 0 or len(files) >= 200:
                return files
    return files


def init(lifetime):
    """PID 1 of the container: reap orphans, exit after `lifetime` seconds.
    The kernel protects PID 1 from SIGKILL sent inside the container, so
    kill_everything() cannot take the sandbox down."""
    end = time.monotonic() + lifetime
    while time.monotonic() < end:
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        time.sleep(0.1)


def main():
    if sys.argv[1:2] == ["init"]:
        return init(int(sys.argv[2]))
    os.chdir(WORKSPACE)
    try:
        req = json.load(sys.stdin)
        op = req["op"]
        if op == "read_file":
            result = read_file(req["path"])
        elif op == "write_file":
            result = write_file(req["path"], req["content"])
        elif op == "shell":
            result = shell(req["parsed"], req["allowed"], req["timeout"])
        elif op == "setup":
            result = setup_files(req["files"])
        elif op == "cleanup":
            kill_everything()
            result = "ok"
        elif op == "snapshot":
            result = snapshot()
        else:
            raise ValueError("unknown operation")
        reply = {"ok": True, "result": result}
    except Exception as e:  # tool failures are results, never crashes
        message = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        reply = {"ok": False, "result": f"{type(e).__name__}: {message}"}
    sys.stdout.write(json.dumps(reply))


if __name__ == "__main__":
    main()

"""Windows process regression. Build first, then pass the built EXE as argv[1]."""

import ctypes
import _winapi
from ctypes import wintypes
from contextlib import contextmanager
from hashlib import sha256
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import shutil
import uuid


KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
KERNEL32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
KERNEL32.CreateFileW.restype = wintypes.HANDLE
KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
KERNEL32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def mentions(path, text):
    return str(path).casefold() in text.replace("/", "\\").casefold()


@contextmanager
def exclusive_read(path):
    # GENERIC_READ, share=0, OPEN_EXISTING
    handle = KERNEL32.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        if not KERNEL32.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def snapshot(root):
    # lstat and a case-sensitive relative name also detect renames. Snapshot
    # junctions as directory entries, without walking their referents.
    tree = {}
    pending = [root]
    while pending:
        path = pending.pop()
        info = path.lstat()
        attributes = info.st_file_attributes
        if attributes & 0x400:
            data = ("link", info.st_size, os.readlink(path))
        elif path.is_dir():
            data = ("dir", info.st_size, None)
            # On fresh NTFS directories lstat can briefly include an extra
            # directory bit even between two snapshots with no child process.
            # Keep FILE_ATTRIBUTE_DIRECTORY, timestamps and all file attributes.
            attributes &= ~0x10000000
            pending.extend(path.iterdir())
        else:
            data = ("file", info.st_size, sha256(path.read_bytes()).hexdigest())
        tree[str(path.relative_to(root))] = (*data, info.st_mtime_ns, attributes)
    return tree


def check_snapshot(root, before):
    after = snapshot(root)
    differences = sorted(name for name in before.keys() | after.keys()
                         if before.get(name) != after.get(name))
    require(not differences, f"Changed entries: {differences}")


def invoke(exe, env, cwd, args, *, stdin=subprocess.DEVNULL):
    return subprocess.run(
        [exe, *args], cwd=cwd, env=env, stdin=stdin, timeout=15,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8",
    )


def check_result(result, code):
    require(result.returncode == code,
            f"Expected {code}, got {result.returncode}\n{result.stdout}\n{result.stderr}")
    require("\x1b" not in result.stdout + result.stderr, "Unexpected terminal escape")


def terminal_input_worker(exe):
    # This worker owns a private console. The child inherits its CONIN$ and
    # receives two independent pipes for output. No key is fed to CONIN$.
    with open("CONIN$", "rb", buffering=0) as console:
        mode = wintypes.DWORD()
        handle = msvcrt.get_osfhandle(console.fileno())
        if not KERNEL32.GetConsoleMode(handle, ctypes.byref(mode)):
            raise ctypes.WinError(ctypes.get_last_error())
        probe = invoke(sys.executable, os.environ, Path.cwd(), [
            "-c", "import sys; print(sys.stdin.isatty(), sys.stdout.isatty())",
        ], stdin=console)
        check_result(probe, 0)
        require(probe.stdout.strip() == "True False", f"Child stream types: {probe.stdout}")
        result = invoke(exe, os.environ, Path.cwd(), [], stdin=console)
    check_result(result, 0)
    require("--dry-run" in result.stdout and not result.stderr,
            f"Expected redirected help: {result.stdout}\n{result.stderr}")


def private_console_test(exe, env, cwd, scenario):
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = subprocess.SW_HIDE
    result = subprocess.run(
        [sys.executable, "-B", __file__, "--terminal-worker", str(exe), scenario],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, startupinfo=startup,
        creationflags=subprocess.CREATE_NEW_CONSOLE, timeout=25, encoding="utf-8",
    )
    check_result(result, 0)


def run(exe, root):
    install, profile, work, tmp = [root / name for name in ("install", "profile", "work", "tmp")]
    local = profile / "AppData" / "Local"
    roaming = profile / "AppData" / "Roaming"
    sentinel = profile / ".gemini" / "bin" / "agy.exe"
    target = install / "resources" / "bin" / "language_server.exe"
    extension = install / "resources" / "app" / "extensions" / "agy"
    for directory in (target.parent, sentinel.parent, extension, work, tmp, local, roaming):
        directory.mkdir(parents=True)
    (install / "Antigravity.exe").write_bytes(b"synthetic installation marker")
    original = b"arbitrary fixture [ineligible] data"
    target.write_bytes(original)
    sentinel.write_bytes(original)
    env = dict(os.environ, AG_UNLOCK_ONLY="1", AG_UNLOCK_DIR=str(install),
               USERPROFILE=str(profile), HOME=str(profile), LOCALAPPDATA=str(local),
               APPDATA=str(roaming), TEMP=str(tmp), TMP=str(tmp), PYTHONIOENCODING="utf-8")
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        env[var] = str(profile / "Programs")

    def preview(expected_code, **overrides):
        before = snapshot(root)
        result = invoke(exe, env | overrides, work, ["patch", "--dry-run"])
        check_snapshot(root, before)
        check_result(result, expected_code)
        require(not mentions(sentinel, result.stdout + result.stderr),
                "External profile was treated as an installation target")
        return result

    for _ in range(2):
        result = preview(0)
        planned = [Path(line.removeprefix("ИЗМЕНИТЬ ")) for line in result.stdout.splitlines()
                   if line.startswith("ИЗМЕНИТЬ ")]
        require(planned == [target] and not result.stderr,
                f"Unexpected plan: {result.stdout}\n{result.stderr}")
    print(f"Recognized planned targets: {len(planned)}; snapshot differences: 0 (two runs)")

    backup = target.with_name(target.name + ".ag_backup")
    result_bytes = b"arbitrary fixture [inexigible] data"
    receipt = (b"AG-RECOVERY-v1\0" + sha256(original).digest()
               + sha256(result_bytes).digest() + original)
    backup.write_bytes(receipt)
    preview(0)
    displaced = work / "displaced-client"
    target.rename(displaced)
    try:
        missing = preview(1)
        require(mentions(backup, missing.stderr), missing.stderr)
        before = snapshot(root)
        rollback = invoke(exe, env, work, ["revert"])
        check_result(rollback, 1)
        require(mentions(backup, rollback.stderr), rollback.stderr)
        check_snapshot(root, before)
    finally:
        displaced.rename(target)
    backup.write_bytes(b"incomplete")
    preview(1)
    backup.unlink()

    before = snapshot(root)
    with exclusive_read(target):
        locked = invoke(exe, env, work, ["patch", "--dry-run"])
    check_snapshot(root, before)
    check_result(locked, 1)
    require(mentions(target, locked.stderr) and "32" in locked.stderr,
            f"Missing sharing violation and target path: {locked.stderr}")

    missing = preview(1, AG_UNLOCK_DIR=str(root / "missing"))
    require(mentions(root / "missing", missing.stderr), missing.stderr)
    for flag in ("--dry-rnu", "--unknown"):
        before = snapshot(root)
        bad = invoke(exe, env, work, ["patch", flag])
        check_result(bad, 2)
        require(flag in bad.stderr, f"Missing invalid argument in stderr: {bad.stderr}")
        check_snapshot(root, before)

    # A genuine NTFS junction pointing to a different synthetic tree. A
    # valid recovery record makes a missed guard observable during rollback.
    external = profile / "outside"
    external.mkdir()
    js = external / "main.js"
    old, current = b"original example", b"edited example"
    js.write_bytes(current)
    js.with_name("main.js.ag_backup").write_bytes(
        b"AG-RECOVERY-v1\0" + sha256(old).digest() + sha256(current).digest() + old)
    junction = install / "resources" / "app" / "dist"
    _winapi.CreateJunction(str(external), str(junction))
    try:
        escaped = preview(1)
        require(mentions(junction, escaped.stderr), escaped.stderr)
        before = snapshot(root)
        rollback = invoke(exe, env, work, ["unpatch"])
        check_snapshot(root, before)
        check_result(rollback, 1)
        require(mentions(junction, rollback.stderr), rollback.stderr)
    finally:
        junction.rmdir()

    before = snapshot(root)
    for scenario in ("redirected", "exit", "cmd", "ctrl-c"):
        private_console_test(exe, env, work, scenario)
    check_snapshot(root, before)
    # Windows PowerShell writes its own startup cache into the synthetic
    # LOCALAPPDATA when the host starts. The menu and mode checks still run.
    private_console_test(exe, env, work, "powershell")
    print("Existing and incomplete backups, locked file, missing install, invalid flags, junction,"
          " terminal stdin + redirected stdout, cmd and PowerShell shared menu,"
          " normal exit and Ctrl+C console modes/cursor: passed")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--terminal-worker":
        if sys.argv[3] == "redirected":
            terminal_input_worker(Path(sys.argv[2]))
        else:
            from windows_console import menu_test
            menu_test(Path(sys.argv[2]), sys.argv[3])
    elif len(sys.argv) == 2:
        binary = Path(sys.argv[1]).resolve(strict=True)
        # Keep fixtures in Cargo's generated files. Inherit the directory ACL
        # so restricted Windows process tokens can also read the test tree.
        temporary = binary.parent / f"ag-preview-{uuid.uuid4().hex}"
        temporary.mkdir()
        try:
            run(binary, temporary)
        finally:
            resolved = temporary.resolve(strict=True)
            require(resolved == temporary and resolved.parent == binary.parent,
                    f"Unexpected fixture path before cleanup: {resolved}")
            shutil.rmtree(resolved)
    else:
        raise SystemExit("Usage: py -3 tests/test_dry_run.py <built-exe>")

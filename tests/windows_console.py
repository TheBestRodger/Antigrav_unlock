"""Interact with a private Windows console created by the process test."""

from contextlib import contextmanager
import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import signal
import subprocess
import time


k32 = ctypes.WinDLL("kernel32", use_last_error=True)


class KeyEvent(ctypes.Structure):
    _fields_ = [("down", w.BOOL), ("repeat", w.WORD), ("vk", w.WORD),
                ("scan", w.WORD), ("char", w.WCHAR), ("state", w.DWORD)]


class InputRecord(ctypes.Structure):
    _fields_ = [("type", w.WORD), ("key", KeyEvent)]


class CursorInfo(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("visible", w.BOOL)]


k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k32.CreateFileW.restype = w.HANDLE
k32.CloseHandle.argtypes = [w.HANDLE]
k32.GetConsoleMode.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
k32.GetConsoleCursorInfo.argtypes = [w.HANDLE, ctypes.POINTER(CursorInfo)]
# The by-value COORD parameter consists of two 16-bit integers. Zero is (0,0).
k32.ReadConsoleOutputCharacterW.argtypes = [
    w.HANDLE, w.LPWSTR, w.DWORD, ctypes.c_uint32, ctypes.POINTER(w.DWORD)]
k32.WriteConsoleInputW.argtypes = [
    w.HANDLE, ctypes.POINTER(InputRecord), w.DWORD, ctypes.POINTER(w.DWORD)]
k32.GenerateConsoleCtrlEvent.argtypes = [w.DWORD, w.DWORD]


def ok(result):
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())


@contextmanager
def console_handle(device):
    handle = k32.CreateFileW(device, 0xC0000000, 3, None, 3, 0, None)
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield handle
    finally:
        ok(k32.CloseHandle(handle))


def state(in_handle, out_handle):
    modes = []
    for handle in (in_handle, out_handle):
        mode = w.DWORD()
        ok(k32.GetConsoleMode(handle, ctypes.byref(mode)))
        modes.append(mode.value)
    cursor = CursorInfo()
    ok(k32.GetConsoleCursorInfo(out_handle, ctypes.byref(cursor)))
    return *modes, cursor.size, cursor.visible


def screen(handle):
    count = w.DWORD()
    chars = ctypes.create_unicode_buffer(8192)
    ok(k32.ReadConsoleOutputCharacterW(handle, chars, len(chars), 0, ctypes.byref(count)))
    return chars[:count.value]


def enter_zero(handle):
    events = [InputRecord(1, KeyEvent(down, 1, vk, 0, char, 0))
              for vk, char in [(0x30, "0"), (0x0D, "\r")] for down in (1, 0)]
    written = w.DWORD()
    ok(k32.WriteConsoleInputW(handle, (InputRecord * len(events))(*events),
                              len(events), ctypes.byref(written)))
    if written.value != len(events):
        raise AssertionError("Partial console input")


def menu_test(exe, scenario):
    system = Path(os.environ["SystemRoot"]) / "System32"
    program = exe
    command = [exe]
    shell_setup = None
    if scenario == "cmd":
        program = system / "cmd.exe"
        shell_setup = [program, "/d", "/c", "exit 0"]
        command = 'cmd.exe /d /s /c ""%AG_TEST_BIN%""'
    elif scenario == "powershell":
        program = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        shell_setup = [program, "-NoProfile", "-NonInteractive", "-Command", "exit 0"]
        command = [program, "-NoProfile", "-NonInteractive", "-Command",
                   "& $env:AG_TEST_BIN; exit $LASTEXITCODE"]
    elif scenario not in ("ctrl-c", "exit"):
        raise ValueError(scenario)
    # GenerateConsoleCtrlEvent broadcasts exclusively within this worker's
    # new console. A Python handler keeps only the test driver alive.
    signal.signal(signal.SIGINT, lambda *_: None)
    with console_handle("CONIN$") as inp, console_handle("CONOUT$") as out:
        with open("CONIN$", "rb", buffering=0) as ci, open("CONOUT$", "wb", buffering=0) as co:
            # cmd and Windows PowerShell initialize their console modes when
            # starting. Take the baseline in their initialized console.
            if shell_setup is not None:
                subprocess.run(shell_setup, stdin=ci, stdout=co, stderr=co, timeout=8, check=True)
            before = state(inp, out)
            proc = subprocess.Popen(command, executable=program, env=dict(os.environ, AG_TEST_BIN=str(exe)),
                                    stdin=ci, stdout=co, stderr=co)
        try:
            deadline = time.monotonic() + 10
            while "Выбор:" not in screen(out):
                if time.monotonic() > deadline or proc.poll() is not None:
                    raise AssertionError(f"{scenario}: menu not visible in shared console: {screen(out).rstrip()}")
                time.sleep(0.04)
            if scenario == "ctrl-c":
                ok(k32.GenerateConsoleCtrlEvent(0, 0))
            else:
                enter_zero(inp)
            code = proc.wait(timeout=8)
            if scenario == "ctrl-c":
                if code != 0xC000013A:
                    raise AssertionError(f"Unexpected Ctrl+C exit code {code}")
            elif code != 0 or "Выход." not in screen(out):
                raise AssertionError(f"{scenario}: missing normal menu exit (code {code})")
            after = state(inp, out)
            if after != before:
                raise AssertionError(f"{scenario}: modes, cursor changed from {before} to {after}")
        finally:
            if proc.poll() is None:
                ok(k32.GenerateConsoleCtrlEvent(0, 0))
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

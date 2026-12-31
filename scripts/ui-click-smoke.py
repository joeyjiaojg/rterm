#!/usr/bin/env python3
"""Windows real-input smoke test for rterm-ui.

Launches the release GUI binary, drives it with real mouse/keyboard events
(SetCursorPos + mouse_event + keybd_event) and watches every top-level window
while doing so. It asserts that opening a local shell (PowerShell or cmd.exe)
never pops up an extra console / Windows Terminal window — the shell must run
inside the rterm tab through ConPTY.

Requirements: Windows, Python 3, Pillow. Run from the repository root:

    python scripts/ui-click-smoke.py [--exe target/release/rterm-ui.exe] [--out dist/ui-smoke]

Exit code 0 means all checks passed; screenshots of each step are written to --out.
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from PIL import ImageGrab

user32 = ctypes.windll.user32
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    pass

CONSOLE_CLASSES = (
    "ConsoleWindowClass",
    "CASCADIA_HOSTING_WINDOW_CLASS",
    "PseudoConsoleWindow",
    "OpenConsoleWindow",
    "ConsoleTraceWindow",
)
# Windows that are not app windows (IME candidate lists, tooltips, shadows).
IGNORED_CLASSES = (
    "IME",
    "MSCTFIME UI",
    "tooltips_class32",
    "SysShadow",
    "ForegroundStaging",
)
LOGICAL_WIDTH = 1440.0


def all_windows():
    out = []
    enum_proc = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)

    def cb(hwnd, _lparam):
        n = user32.GetWindowTextLengthW(hwnd)
        title = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, title, n + 1)
        cls = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(hwnd, cls, 128)
        pid = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        rect = wt.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        out.append({
            "hwnd": hwnd,
            "pid": pid.value,
            "title": title.value,
            "cls": cls.value,
            "visible": bool(user32.IsWindowVisible(hwnd)),
            "rect": (rect.left, rect.top, rect.right, rect.bottom),
        })
        return True

    user32.EnumWindows(enum_proc(cb), 0)
    return out


def process_tree(root_pid):
    """Return {pid: name} for root_pid and all its descendants (empty on failure)."""
    csv = ""
    for _ in range(3):
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                 "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name | ConvertTo-Csv -NoTypeInformation"],
                capture_output=True, timeout=25,
            )
            csv = (res.stdout or b"").decode("utf-8", "replace")
        except Exception:
            csv = ""
        if csv.strip():
            break
        time.sleep(0.4)
    rows = []
    for line in csv.splitlines()[1:]:
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            rows.append((int(parts[0]), int(parts[1]), parts[2]))
    tree = {root_pid: "rterm-ui.exe"}
    changed = True
    while changed:
        changed = False
        for pid, ppid, name in rows:
            if ppid in tree and pid not in tree:
                tree[pid] = name
                changed = True
    return tree


class Watcher(threading.Thread):
    """Polls top-level windows every 40 ms and records windows absent from the baseline."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop_evt = threading.Event()
        self.baseline = {w["hwnd"] for w in all_windows() if w["visible"] and w["title"]}
        self.events = {}

    def run(self):
        while not self.stop_evt.is_set():
            for w in all_windows():
                if not w["visible"] or not w["title"] or w["hwnd"] in self.baseline:
                    continue
                if any(w["cls"].startswith(c) for c in IGNORED_CLASSES):
                    continue
                self.events.setdefault(w["hwnd"], w)
            time.sleep(0.04)

    def stop(self):
        self.stop_evt.set()
        self.join(timeout=1)
        return list(self.events.values())


class Ui:
    def __init__(self, hwnd, out_dir):
        self.hwnd = hwnd
        self.out_dir = out_dir
        rect = wt.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        client = wt.RECT()
        user32.GetClientRect(hwnd, ctypes.byref(client))
        origin = wt.POINT(0, 0)
        user32.ClientToScreen(hwnd, ctypes.byref(origin))
        self.window_rect = (rect.left, rect.top, rect.right, rect.bottom)
        self.offset = (origin.x - rect.left, origin.y - rect.top)
        self.scale = client.right / LOGICAL_WIDTH if client.right else 1.0

    def client_point(self, lx, ly):
        pt = wt.POINT(int(round(lx * self.scale)), int(round(ly * self.scale)))
        user32.ClientToScreen(self.hwnd, ctypes.byref(pt))
        return pt.x, pt.y

    def click(self, lx, ly, double=False):
        x, y = self.client_point(lx, ly)
        user32.SetForegroundWindow(self.hwnd)
        time.sleep(0.3)
        user32.SetCursorPos(x, y)
        time.sleep(0.12)
        for _ in range(2 if double else 1):
            user32.mouse_event(0x0002, 0, 0, 0, 0)  # LEFTDOWN
            time.sleep(0.04)
            user32.mouse_event(0x0004, 0, 0, 0, 0)  # LEFTUP
            time.sleep(0.07)

    def screenshot(self, name):
        img = ImageGrab.grab().crop(self.window_rect)
        path = os.path.join(self.out_dir, name)
        img.save(path)
        return path


def key_tap(vk, shift=False, ctrl=False):
    if shift:
        user32.keybd_event(0x10, 0, 0, 0)
    if ctrl:
        user32.keybd_event(0x11, 0, 0, 0)
    user32.keybd_event(vk, 0, 0, 0)
    time.sleep(0.02)
    user32.keybd_event(vk, 0, 2, 0)
    if ctrl:
        user32.keybd_event(0x11, 0, 2, 0)
    if shift:
        user32.keybd_event(0x10, 0, 2, 0)
    time.sleep(0.04)


def type_text(text):
    for ch in text:
        res = user32.VkKeyScanW(ord(ch))
        if res == -1:
            continue
        key_tap(res & 0xFF, bool((res >> 8) & 1))


def paste_text(text):
    """Paste via clipboard so an active CJK IME cannot compose the ASCII letters."""
    try:
        subprocess.run(["clip"], input=text.encode("utf-16le"), check=True, timeout=5)
    except Exception:
        type_text(text)
        return
    key_tap(0x41, ctrl=True)  # Ctrl+A
    time.sleep(0.1)
    key_tap(0x56, ctrl=True)  # Ctrl+V
    time.sleep(0.2)


class Smoke:
    def __init__(self):
        self.failures = []

    def check(self, ok, message):
        print(("PASS  " if ok else "FAIL  ") + message)
        if not ok:
            self.failures.append(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", default=os.path.join("target", "release", "rterm-ui.exe"))
    parser.add_argument("--out", default=os.path.join("dist", "ui-smoke"))
    args = parser.parse_args()
    exe = os.path.abspath(args.exe)
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    if not os.path.isfile(exe):
        print(f"binary not found: {exe} (run: cargo build --release --workspace)")
        return 2

    data_dir = tempfile.mkdtemp(prefix="rterm-smoke-")
    # CREATE_NEW_CONSOLE reproduces a console-subsystem launch (what Explorer does
    # for CUI binaries); a GUI-subsystem binary ignores it and shows no window.
    proc = subprocess.Popen(
        [exe, "--data-dir", data_dir],
        creationflags=subprocess.CREATE_NEW_CONSOLE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    smoke = Smoke()
    try:
        win = None
        for _ in range(80):
            time.sleep(0.25)
            for w in all_windows():
                if w["pid"] == proc.pid and w["visible"] and w["title"]:
                    win = w
                    break
            if win:
                break
        if not win:
            print("FAIL  main window did not appear")
            return 1
        ui = Ui(win["hwnd"], out)
        print(f"window: {win['title']!r} offset={ui.offset} scale={ui.scale:.2f}")
        time.sleep(1.0)

        own_console = [w for w in all_windows() if w["pid"] == proc.pid and w["cls"] in CONSOLE_CLASSES]
        smoke.check(not own_console, f"rterm-ui owns no console window (found {own_console})")

        def step(label, action, wait):
            watcher = Watcher()
            watcher.start()
            action()
            time.sleep(wait)
            popped = watcher.stop()
            smoke.check(not popped, f"{label}: no new top-level windows ({[(w['title'], w['cls']) for w in popped]})")
            return process_tree(proc.pid)

        # 1) toolbar "Local shell" -> PowerShell inside the tab
        tree = step("Local shell click", lambda: ui.click(337, 21), 2.8)
        names = [n.lower() for n in tree.values()]
        smoke.check("powershell.exe" in names or "pwsh.exe" in names, f"PowerShell spawned as ConPTY child ({sorted(set(names))})")
        ui.screenshot("01-local-shell.png")

        # 2) run cmd.exe inside the PowerShell tab
        def run_cmd():
            ui.click(700, 350)
            time.sleep(0.4)
            type_text("cmd")
            key_tap(0x0D)

        tree = step("type `cmd` inside the tab", run_cmd, 2.0)
        names = [n.lower() for n in tree.values()]
        smoke.check("cmd.exe" in names, f"cmd.exe runs inside the tab ({sorted(set(names))})")
        ui.screenshot("02-cmd-inside-tab.png")
        type_text("exit")
        key_tap(0x0D)
        time.sleep(1.0)

        # 3) quick connect `local cmd.exe`
        def quick_cmd():
            ui.click(500, 21)
            time.sleep(0.3)
            paste_text("local cmd.exe")
            ui.click(692, 21)

        tree = step("quick connect `local cmd.exe`", quick_cmd, 3.0)
        names = [n.lower() for n in tree.values()]
        smoke.check(names.count("conhost.exe") >= 2 and "cmd.exe" in names,
                    f"cmd.exe tab spawned with its own ConPTY host ({sorted(set(names))})")
        ui.screenshot("03-quick-connect-cmd.png")

        # 4) interactive command inside the cmd.exe tab
        def run_echo():
            ui.click(700, 420)
            time.sleep(0.3)
            type_text("echo rterm-cmd-ok")
            key_tap(0x0D)

        step("type `echo rterm-cmd-ok` in cmd tab", run_echo, 1.5)
        ui.screenshot("04-cmd-echo.png")

        # 5) close the active cmd tab through its X button
        ui.click(601, 69)
        time.sleep(0.6)
        ui.screenshot("05-cmd-tab-closed.png")
        smoke.check(proc.poll() is None, "rterm-ui still running after closing the cmd tab")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        shutil.rmtree(data_dir, ignore_errors=True)

    if smoke.failures:
        print(f"\n{len(smoke.failures)} check(s) failed")
        return 1
    print(f"\nall checks passed — screenshots in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

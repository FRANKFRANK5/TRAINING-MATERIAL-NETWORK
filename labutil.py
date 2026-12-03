"""
labutil.py - small helpers shared by all the lab scripts.
Standard library only. Nothing to install.
"""
import os
import sys
import time

if os.name == "nt":
    os.system("")  # lets Windows 10+ terminals show ANSI colours

FAST = "--fast" in sys.argv                      # skip pauses (useful for testing)
COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

_CODES = {"red": 31, "green": 32, "yellow": 33, "blue": 34,
          "magenta": 35, "cyan": 36, "grey": 90, "bold": 1}


def paint(text, color):
    """Wrap text in an ANSI colour (or return it unchanged if colour is off)."""
    if not COLOR or color not in _CODES:
        return text
    return f"\033[{_CODES[color]}m{text}\033[0m"


def banner(title, subtitle=""):
    line = "=" * 72
    print()
    print(paint(line, "cyan"))
    print(paint(f"  {title}", "bold"))
    if subtitle:
        print(f"  {subtitle}")
    print(paint(line, "cyan"))


def pause(message="  [press Enter to continue] "):
    """Wait for the teacher/student to press Enter (skipped with --fast)."""
    if FAST:
        return
    try:
        input(paint(message, "grey"))
    except EOFError:
        pass


def wait(seconds):
    """Small delay so students can follow the animation (skipped with --fast)."""
    if not FAST:
        time.sleep(seconds)


def hexdump(data, max_bytes=48, indent="    "):
    """Classic hex + ASCII view of some bytes."""
    lines = []
    shown = data[:max_bytes]
    for i in range(0, len(shown), 16):
        chunk = shown[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{i:04x}  {hx:<47}  {asc}")
    if len(data) > max_bytes:
        lines.append(f"{indent}... ({len(data) - max_bytes} more bytes not shown)")
    return "\n".join(lines)


def inet_checksum(data):
    """The 16-bit one's-complement checksum used by IP, TCP and UDP."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def bar(used, total, fill="#", empty="."):
    """A little buffer gauge, e.g. [####......]"""
    used = max(0, min(used, total))
    return "[" + fill * used + empty * (total - used) + "]"
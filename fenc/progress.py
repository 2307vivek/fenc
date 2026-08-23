"""Terminal progress display for fenc."""

import sys
import time
from pathlib import Path

TERM_WIDTH = 120
SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴"]

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
RESET = "\033[0m"
BOLD = "\033[1m"


class ProgressTracker:
    def __init__(
        self,
        files: list[Path],
        base: Path,
        mode: str,
        show: bool = True,
        quiet: bool = False,
    ):
        self.files = files
        self.base = base
        self.mode = mode
        self.quiet = quiet
        self.show = show and sys.stderr.isatty() and not quiet
        self.total = len(files)
        self.done = 0
        self.failed = 0
        self.bytes_processed = 0
        self.total_bytes = sum(f.stat().st_size for f in files)
        self.start_time = time.time()
        self.last_update = 0.0
        self.spinner_idx = 0
        self.current_file: Path | None = None
        self._frame = False

        if self.show:
            self._print_header()

    def _print_header(self) -> None:
        verb = "Encrypting" if self.mode == "encrypt" else "Decrypting"
        print(f"{BOLD}{verb} {self.total} file(s)...{RESET}", file=sys.stderr)

    def start_file(self, path: Path) -> None:
        self.current_file = path
        if not self.show:
            return
        self._draw()

    def finish_file(self, success: bool, size: int) -> None:
        if success:
            self.done += 1
        else:
            self.failed += 1
        self.bytes_processed += size
        if self.show:
            self._draw()
        self.current_file = None

    def _lines(self, now: float) -> tuple[str, str]:
        pct = (self.done + self.failed) / self.total * 100 if self.total else 100
        bar_len = 25
        filled = int(bar_len * pct / 100)
        bar = f"{GREEN}{'█' * filled}{RESET}{'░' * (bar_len - filled)}"

        elapsed = now - self.start_time
        speed = self.bytes_processed / elapsed if elapsed > 0 else 0
        remaining_bytes = self.total_bytes - self.bytes_processed
        eta = remaining_bytes / speed if speed > 0 else 0

        def fmt_speed(bps: float) -> str:
            for unit in ["B/s", "KB/s", "MB/s", "GB/s"]:
                if bps < 1024:
                    return f"{bps:.1f}{unit}"
                bps /= 1024
            return f"{bps:.1f}TB/s"

        def fmt_time(sec: float) -> str:
            if sec < 60:
                return f"{sec:.0f}s"
            m, s = divmod(sec, 60)
            return f"{m:.0f}m{s:.0f}s"

        verb = "Encrypting" if self.mode == "encrypt" else "Decrypting"
        current = ""
        if self.current_file is not None:
            name = self.current_file.name
            max_name = TERM_WIDTH - 3
            if len(name) > max_name:
                name = "…" + name[-(max_name - 1):]
            self.spinner_idx = (self.spinner_idx + 1) % len(SPINNER_FRAMES)
            current = f"{SPINNER_FRAMES[self.spinner_idx]} {name}"

        failed_str = f" {RED}{self.failed} failed{RESET}" if self.failed else ""
        status = (
            f"{verb}: [{bar}] {pct:5.1f}% "
            f"{self.done + self.failed}/{self.total}{failed_str} "
            f"{fmt_speed(speed):>8}  ETA: {fmt_time(eta):>6}"
        )
        return current, status

    def _draw(self) -> None:
        now = time.time()
        if now - self.last_update < 0.05 and self.current_file is not None:
            return
        self.last_update = now

        current, status = self._lines(now)
        up = "\r\x1b[1A" if self._frame else ""
        print(
            f"{up}\x1b[2K{current[:TERM_WIDTH]}\n\r\x1b[2K{status[:TERM_WIDTH]}",
            end="",
            file=sys.stderr,
            flush=True,
        )
        self._frame = True

    def close(self) -> None:
        if not self.show:
            return
        self.current_file = None
        _, status = self._lines(time.time())
        if self._frame:
            print(
                f"\r\x1b[1A\x1b[2K{status[:TERM_WIDTH]}\x1b[J",
                end="",
                file=sys.stderr,
                flush=True,
            )
        else:
            print(status[:TERM_WIDTH], end="", file=sys.stderr, flush=True)
        print(file=sys.stderr)

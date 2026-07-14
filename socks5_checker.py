#!/usr/bin/env python3
"""SOCKS5 proxy list downloader and checker."""

from __future__ import annotations

import argparse
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional
from urllib.parse import urlparse

import requests

# --- terminal helpers ---------------------------------------------------------

GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"
CLEAR_LINE = "\033[2K"
MOVE_UP = "\033[1A"

# IP:PORT anywhere in a line (optional scheme / userinfo / path wrapped around it)
PROXY_RE = re.compile(
    r"(?:socks5h?://|socks4a?://|https?://)?"
    r"(?:[^\s:@/]+:[^\s:@/]+@)?"
    r"(?P<host>"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|"
    r"(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)+)"
    r")"
    r":(?P<port>\d{1,5})"
)

DEFAULT_TIMEOUT = 5.0
DEFAULT_THREADS = 100
DEFAULT_LISTS = "lists.txt"
DEFAULT_INPUT = "socks5.txt"
DEFAULT_OUTPUT = "socks5_live.txt"
# Used when -domain is not provided: try each URL, with 1 retry per URL.
DEFAULT_TEST_URLS = (
    "http://httpbin.org/",
    "http://ip-api.com/json",
)


def build_test_url(domain: str) -> str:
    """Accept a bare host or full URL; always return an absolute http(s) URL."""
    domain = domain.strip()
    if not domain:
        raise ValueError("domain must not be empty")
    if "://" not in domain:
        domain = "http://" + domain
    parsed = urlparse(domain)
    if not parsed.netloc:
        raise ValueError(f"invalid domain: {domain}")
    # Bare host with no path → hit the root
    if not parsed.path:
        return domain.rstrip("/") + "/"
    return domain


def enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


class ProgressUI:
    """Scroll LIVE/DEAD lines while keeping a progress bar pinned to the bottom."""

    def __init__(self, total: int) -> None:
        self.total = total
        self.checked = 0
        self.live = 0
        self.dead = 0
        self._lock = threading.Lock()
        self._started = False

    def _progress_line(self) -> str:
        pct = (self.checked / self.total * 100) if self.total else 100.0
        bar_w = 24
        filled = int(bar_w * self.checked / self.total) if self.total else bar_w
        bar = f"{'#' * filled}{'-' * (bar_w - filled)}"
        return (
            f"{CYAN}{BOLD}[{bar}]{RESET} "
            f"{BOLD}{self.checked}/{self.total}{RESET} "
            f"({pct:5.1f}%)  "
            f"{GREEN}LIVE:{RESET} {self.live}  "
            f"{RED}DEAD:{RESET} {self.dead}"
        )

    def start(self) -> None:
        with self._lock:
            sys.stdout.write(HIDE_CURSOR)
            sys.stdout.write(self._progress_line() + "\n")
            sys.stdout.flush()
            self._started = True

    def _print_above_progress(self, message: str) -> None:
        # Move onto the progress line, clear it, print the result, then redraw progress.
        sys.stdout.write(f"\r{CLEAR_LINE}")
        sys.stdout.write(MOVE_UP + f"\r{CLEAR_LINE}")
        sys.stdout.write(message + "\n")
        sys.stdout.write(self._progress_line() + "\n")
        sys.stdout.flush()

    def report(self, proxy: str, is_live: bool) -> None:
        with self._lock:
            self.checked += 1
            if is_live:
                self.live += 1
                tag = f"{GREEN}{BOLD}LIVE{RESET}"
            else:
                self.dead += 1
                tag = f"{RED}{BOLD}DEAD{RESET}"
            line = f"[{tag}] {proxy}"
            if self._started:
                self._print_above_progress(line)
            else:
                print(line)

    def finish(self) -> None:
        with self._lock:
            if self._started:
                # Leave final progress line in place and restore cursor.
                sys.stdout.write(SHOW_CURSOR)
                sys.stdout.flush()
            else:
                sys.stdout.write(SHOW_CURSOR)
                sys.stdout.flush()


def extract_proxy(line: str) -> Optional[str]:
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("//"):
        return None

    match = PROXY_RE.search(line)
    if not match:
        return None

    host = match.group("host")
    port = int(match.group("port"))
    if not (1 <= port <= 65535):
        return None

    # Keep brackets for IPv6 so host:port stays unambiguous
    if host.startswith("[") and host.endswith("]"):
        return f"{host}:{port}"

    # Basic IPv4 sanity (skip obvious junk like 999.999.999.999)
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        parts = [int(p) for p in host.split(".")]
        if any(p > 255 for p in parts):
            return None

    return f"{host}:{port}"


def load_urls(path: str) -> list[str]:
    urls: list[str] = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            urls.append(line)
    return urls


def fetch_list(url: str, timeout: float) -> list[str]:
    proxies: list[str] = []
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "socks5-checker/1.0"})
        resp.raise_for_status()
        text = resp.text
    except Exception as exc:
        print(f"{YELLOW}[WARN]{RESET} Failed to download {url}: {exc}")
        return proxies

    for line in text.splitlines():
        proxy = extract_proxy(line)
        if proxy:
            proxies.append(proxy)
    return proxies


def load_proxies_from_file(path: str) -> list[str]:
    """Load and normalize IP:PORT proxies from a local file."""
    proxies: list[str] = []
    seen: set[str] = set()
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for raw in fh:
            proxy = extract_proxy(raw)
            if proxy and proxy not in seen:
                seen.add(proxy)
                proxies.append(proxy)
    return proxies


def download_lists_to_file(lists_path: str, out_path: str, timeout: float) -> list[str]:
    """Download URL lists, normalize to IP:PORT, write to out_path, return unique proxies."""
    urls = load_urls(lists_path)
    if not urls:
        raise FileNotFoundError(f"No URLs found in {lists_path}")

    print(f"{BOLD}Downloading {len(urls)} list(s) from {lists_path}...{RESET}")
    all_proxies: list[str] = []
    for i, url in enumerate(urls, 1):
        host = urlparse(url).netloc or url
        print(f"  [{i}/{len(urls)}] {DIM}{host}{RESET}", end=" ", flush=True)
        found = fetch_list(url, timeout=timeout)
        all_proxies.extend(found)
        print(f"-> {len(found)} proxies")

    seen: set[str] = set()
    unique: list[str] = []
    for proxy in all_proxies:
        key = proxy.lower()
        if key not in seen:
            seen.add(key)
            unique.append(proxy)

    dupes = len(all_proxies) - len(unique)

    with open(out_path, "w", encoding="utf-8") as out:
        out.write("\n".join(unique))
        if unique:
            out.write("\n")

    print(
        f"{BOLD}Removed {dupes} duplicate(s).{RESET} "
        f"Wrote {len(unique)} unique proxies "
        f"(from {len(all_proxies)} raw entries) -> {out_path}\n"
    )
    return unique


def check_socks5(
    proxy: str,
    timeout: float,
    test_urls: list[str],
    stop_event: Optional[threading.Event] = None,
) -> bool:
    """Return True if the proxy can reach any test URL (1 retry per URL)."""
    host, _, port = proxy.rpartition(":")
    proxies = {
        "http": f"socks5h://{host}:{port}",
        "https": f"socks5h://{host}:{port}",
    }
    for test_url in test_urls:
        for _attempt in range(2):  # initial try + 1 retry
            if stop_event is not None and stop_event.is_set():
                return False
            try:
                resp = requests.get(test_url, proxies=proxies, timeout=timeout)
                if resp.status_code == 200:
                    return True
            except Exception:
                pass
    return False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Download SOCKS5 lists and check which proxies are alive. "
            f"Without -input, downloads URLs from {DEFAULT_LISTS} into "
            f"{DEFAULT_INPUT}, then scans. With -input, skips download and "
            "scans that file."
        ),
    )
    parser.add_argument(
        "-input",
        dest="input",
        default=None,
        metavar="FILE",
        help=(
            "Proxy list to scan (IP:PORT). If omitted, downloads from "
            f"{DEFAULT_LISTS} into {DEFAULT_INPUT} and scans that."
        ),
    )
    parser.add_argument(
        "-output",
        dest="output",
        default=DEFAULT_OUTPUT,
        metavar="FILE",
        help=f"File to write live IP:PORT proxies (default: {DEFAULT_OUTPUT}).",
    )
    parser.add_argument(
        "-timeout",
        dest="timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SEC",
        help=f"Per-proxy connect/read timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "-domain",
        dest="domain",
        default=None,
        metavar="HOST",
        help=(
            "Domain or URL to verify through each proxy. If omitted, tries "
            f"{DEFAULT_TEST_URLS[0]} and {DEFAULT_TEST_URLS[1]} "
            "(1 retry each). Examples: example.com, https://example.com/path"
        ),
    )
    parser.add_argument(
        "-threads",
        "-workers",
        dest="threads",
        type=int,
        default=DEFAULT_THREADS,
        metavar="N",
        help=f"Number of check threads (default: {DEFAULT_THREADS}).",
    )
    parser.add_argument(
        "-download-only",
        dest="download_only",
        action="store_true",
        help=(
            f"Only download URLs from {DEFAULT_LISTS} into {DEFAULT_INPUT} "
            "(normalize to IP:PORT). Do not scan."
        ),
    )
    return parser.parse_args()


def main() -> int:
    enable_windows_ansi()
    args = parse_args()

    if args.timeout <= 0:
        print(f"{RED}Timeout must be > 0{RESET}", file=sys.stderr)
        return 1
    if args.threads < 1:
        print(f"{RED}Threads must be >= 1{RESET}", file=sys.stderr)
        return 1

    # -download-only: pull lists.txt -> socks5.txt and exit
    if args.download_only:
        if args.input is not None:
            print(
                f"{YELLOW}[WARN]{RESET} -download-only ignores -input; "
                f"writing to {DEFAULT_INPUT}"
            )
        if not os.path.isfile(DEFAULT_LISTS):
            print(f"{RED}Missing {DEFAULT_LISTS} (list of download URLs){RESET}", file=sys.stderr)
            return 1
        try:
            unique = download_lists_to_file(
                DEFAULT_LISTS,
                DEFAULT_INPUT,
                timeout=max(args.timeout, 10.0),
            )
        except FileNotFoundError as exc:
            print(f"{RED}{exc}{RESET}", file=sys.stderr)
            return 1
        print(f"{BOLD}Download complete.{RESET} {len(unique)} proxies in {DEFAULT_INPUT}")
        return 0

    if args.domain:
        try:
            test_urls = [build_test_url(args.domain)]
        except ValueError as exc:
            print(f"{RED}{exc}{RESET}", file=sys.stderr)
            return 1
    else:
        test_urls = list(DEFAULT_TEST_URLS)

    print(f"{BOLD}Test target(s):{RESET} {', '.join(test_urls)}")
    if args.domain is None:
        print(f"{DIM}(1 retry per URL, timeout={args.timeout}s){RESET}")

    # No -input: use existing socks5.txt if present, else download lists.txt -> socks5.txt
    # With -input: skip download, scan the given file
    if args.input is None:
        scan_path = DEFAULT_INPUT
        if os.path.isfile(DEFAULT_INPUT):
            print(
                f"{BOLD}Found {DEFAULT_INPUT} — skipping download.{RESET}"
            )
            unique = load_proxies_from_file(DEFAULT_INPUT)
            print(f"{BOLD}Loaded {len(unique)} unique proxies{RESET}\n")
        else:
            if not os.path.isfile(DEFAULT_LISTS):
                print(
                    f"{RED}Missing {DEFAULT_LISTS} (list of download URLs){RESET}",
                    file=sys.stderr,
                )
                return 1
            try:
                unique = download_lists_to_file(
                    DEFAULT_LISTS,
                    DEFAULT_INPUT,
                    timeout=max(args.timeout, 10.0),
                )
            except FileNotFoundError as exc:
                print(f"{RED}{exc}{RESET}", file=sys.stderr)
                return 1
    else:
        scan_path = args.input
        if not os.path.isfile(scan_path):
            print(f"{RED}Input file not found: {scan_path}{RESET}", file=sys.stderr)
            return 1
        print(f"{BOLD}Loading proxies from {scan_path}...{RESET}")
        unique = load_proxies_from_file(scan_path)
        print(f"{BOLD}Loaded {len(unique)} unique proxies{RESET}\n")

    if not unique:
        print(f"{YELLOW}Nothing to check.{RESET}")
        return 0

    print(f"{BOLD}Scanning {len(unique)} proxies from {scan_path}...{RESET}\n")

    ui = ProgressUI(total=len(unique))
    output_lock = threading.Lock()
    stop_event = threading.Event()
    start = time.perf_counter()
    interrupted = False

    # Keep one handle open for the whole run — opening/closing per LIVE hit
    # blows past Linux ulimit ("Too many open files").
    out_fh = open(args.output, "w", encoding="utf-8", buffering=1)

    ui.start()
    pool = ThreadPoolExecutor(max_workers=args.threads)
    try:
        futures = {
            pool.submit(check_socks5, proxy, args.timeout, test_urls, stop_event): proxy
            for proxy in unique
        }
        for fut in as_completed(futures):
            if stop_event.is_set():
                break
            proxy = futures[fut]
            is_live = False
            try:
                is_live = bool(fut.result())
            except Exception:
                is_live = False

            ui.report(proxy, is_live)
            if is_live:
                with output_lock:
                    out_fh.write(proxy + "\n")
                    out_fh.flush()
    except KeyboardInterrupt:
        interrupted = True
        stop_event.set()
        print(
            f"\n{YELLOW}Ctrl+C — cancelling queued work and exiting "
            f"(live proxies already saved to {args.output}).{RESET}"
        )
    finally:
        # Drop pending tasks; don't wait for in-flight requests to finish.
        pool.shutdown(wait=False, cancel_futures=True)
        try:
            out_fh.flush()
            out_fh.close()
        except Exception:
            pass
        ui.finish()

    if interrupted:
        # Force-exit so blocked request threads can't keep the process (and sockets) alive.
        sys.stdout.write(SHOW_CURSOR)
        sys.stdout.flush()
        os._exit(130)

    elapsed = time.perf_counter() - start
    print(
        f"\n{BOLD}Done.{RESET} "
        f"{GREEN}{ui.live} live{RESET}, {RED}{ui.dead} dead{RESET} "
        f"in {elapsed:.1f}s -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

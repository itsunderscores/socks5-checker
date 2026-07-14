# SOCKS5 Checker

Download free SOCKS5 proxy lists, normalize them to `IP:PORT`, and check which ones are alive — with live colored output and threaded scanning.

## Features

- Pulls proxy sources from URLs in `lists.txt` (GitHub raw links work great)
- Strips schemes / auth (`socks5://`, `http://`, `user:pass@`, etc.) down to bare `IP:PORT`
- Deduplicates after download
- Multi-threaded checking with a pinned progress bar
- Color-coded results: **LIVE** (green) / **DEAD** (red)
- Writes live proxies to disk instantly as they’re found
- Safe Ctrl+C exit (cancels queued work; keeps live hits already saved)

## Requirements

- Python 3.9+
- Dependencies:

```bash
pip install -r requirements.txt
```

## Quick start

1. Put list URLs in `lists.txt` (one per line; `#` comments allowed).
2. Run:

```bash
python socks5_checker.py
```

**Default flow**

1. If `socks5.txt` does **not** exist → download URLs from `lists.txt`, normalize, dedupe, write `socks5.txt`
2. If `socks5.txt` **already** exists → skip download and scan it
3. Live proxies are written to `socks5_live.txt` as they pass

## Usage

```bash
python socks5_checker.py [options]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-input FILE` | *(none)* | Scan an existing proxy list (`IP:PORT` lines). Skips download. |
| `-output FILE` | `socks5_live.txt` | Where to write live proxies |
| `-timeout SEC` | `5.0` | Per-request timeout in seconds |
| `-domain HOST` | *(see below)* | Custom test host/URL |
| `-threads N` | `100` | Concurrent check threads (`-workers` also works) |
| `-download-only` | off | Only download/normalize into `socks5.txt` — no scan |

### Examples

```bash
# Download lists + scan (or just scan if socks5.txt exists)
python socks5_checker.py

# Download / refresh socks5.txt only
python socks5_checker.py -download-only

# Scan an existing list with custom settings
python socks5_checker.py -input socks5.txt -output live.txt -timeout 3 -threads 200

# Test proxies against a specific domain
python socks5_checker.py -domain example.com
python socks5_checker.py -domain https://example.com/path
```

## How checking works

**With `-domain`:** each proxy is tested against that host/URL (1 retry).

**Without `-domain`:** each proxy is tried against:

1. `http://httpbin.org/`
2. `http://ip-api.com/json`

…with **1 retry per URL**, using your `-timeout`. A proxy is marked LIVE if any attempt returns HTTP 200.

## Files

| File | Role |
|------|------|
| `lists.txt` | Source URLs to download proxy lists from |
| `socks5.txt` | Normalized `IP:PORT` list (created/updated by download) |
| `socks5_live.txt` | Proxies that passed the check |
| `socks5_checker.py` | Main program |
| `requirements.txt` | Python dependencies |

## Notes

- Free public proxy lists go stale quickly — expect a high DEAD rate.
- On Linux, if you hit `Too many open files`, raise the limit (`ulimit -n 65535`) or lower `-threads`.
- Ctrl+C stops cleanly and keeps whatever was already written to the live output file.

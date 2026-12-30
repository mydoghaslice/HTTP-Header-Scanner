# HTTP Header Scanner

A command-line Python tool that requests a web page and checks its security-related HTTP response headers. It is a learning project aimed at quickly spotting weakly configured sites during a penetration test.

Only scan systems you own or have permission to test.

## Setup

```
python -m venv .venv
.venv\Scripts\activate          # Windows (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
```

## Usage

```
python main.py <url> [-o FILE] [-t SECONDS]
```

| Argument | Meaning |
|---|---|
| `url` | Full target URL, including `http://` or `https://` |
| `-o FILE` | File to save the raw response headers to. An existing file is overwritten. Default: a timestamped `.txt` file |
| `-t SECONDS` | Request timeout. Default: 5 |

## What it reports

1. **Presence:** the percentage of the nine headers below that the response includes.
2. **Value quality:** the percentage of the *present* headers whose value passes its check.

Read the two together. A site can score high on the second number while sending very few headers.

| Header | Passes when |
|---|---|
| `Strict-Transport-Security` | `max-age` is at least 31536000 (one year) |
| `Content-Security-Policy` | **Not graded yet.** The check is unfinished, so this header never passes |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` or `SAMEORIGIN` |
| `Referrer-Policy` | `no-referrer`, `same-origin`, `strict-origin` or `strict-origin-when-cross-origin` |
| `Permissions-Policy` | At least 3 of `geolocation`, `microphone`, `usb`, `payment`, `camera` are listed, and every listed feature is `()` or `(self)` |
| `Cross-Origin-Opener-Policy` | `same-origin`, `same-origin-allow-popups` or `noopener-allow-popups` |
| `Cross-Origin-Resource-Policy` | `same-origin` or `same-site` |
| `Cache-Control` | Exactly `no-store`, `private` or `no-cache` |

## Local testing

`local_website.py` serves test headers on `127.0.0.1:8000`. Start it in one terminal:

```
python local_website.py
```

Then scan it from another:

```
python main.py http://127.0.0.1:8000/good
python main.py http://127.0.0.1:8000/weak
```

| Route | Presence | Value quality |
|---|---|---|
| `/good` | 100% | about 88.9% (CSP is not graded) |
| `/weak` | about 55.6% | 0% |

## Current limitations

- The CSP check is unfinished and prints the split policy as debug output.
- The scan crashes if the response has none of the nine headers, or has a non-2xx status.
- A URL without `http://` or `https://` can show a traceback instead of a friendly message.
- Some values are matched as whole strings, so a header such as `Cache-Control: no-store, max-age=0` fails.

## Files

| File | Purpose |
|---|---|
| `main.py` | Argument parsing, the request, and the checks |
| `headers.py` | Lists of headers and accepted values |
| `local_website.py` | Local test server |
| `test.py` | Scratch script for experimenting with CSP parsing |
| `example.txt` | Sample saved header output |
| `requirements.txt` | Python dependencies |

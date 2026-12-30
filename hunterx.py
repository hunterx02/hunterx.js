#!/usr/bin/env python3
"""hunterx.js - finds endpoints, parameters and secrets in JavaScript files.

Only test targets you are authorised to test.
"""
import argparse
import json
import math
import re
import ssl
import sys
import threading
import time
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

VERSION = "0.3.0"
MAX_BYTES = 15 * 1024 * 1024
REDIRECTS = {301, 302, 303, 307, 308}

# --- patterns ---------------------------------------------------------------
SECRETS = {
    "AWS access key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "Google API key": r"\bAIza[\w-]{35}(?![\w-])",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{50,})",
    "GitLab token": r"\bglpat-[\w-]{20,}",
    "Slack token": r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}",
    "Slack webhook": r"https://hooks\.slack\.com/services/[\w/]{20,}",
    "Stripe secret key": r"\b[sr]k_live_[A-Za-z0-9]{20,}",
    "SendGrid key": r"\bSG\.[\w-]{16,}\.[\w-]{16,}",
    "JWT": r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}",
    "Private key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    "Credentials in URL": r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@\"'`<>]{1,80}:[^\s/@\"'`<>]{3,80}@[\w.-]+",
}
SECRETS = {name: re.compile(rx) for name, rx in SECRETS.items()}
# name = "value" pairs; the value also has to look random (see is_random).
# Values are matched first, then the name before them: far fewer starting points.
VALUE = re.compile(r"""[:=]\s*(["'`])([^"'`\s]{12,200})\1""")
SECRET_NAME = re.compile(
    r"""([\w-]*(?:api_?-?key|secret|token|passw(?:or)?d|private_?-?key|credential)[\w-]*)["'`]?\s*$""", re.I)

# Matches only strings that hold URL characters. The closing quote is not consumed, so
# a stray quote in minified code (e.g. inside a regex) cannot shift every later match.
STRING = re.compile(r"""(["'`])((?:\$\{[^{}\n]{0,200}\}|\\/|[\w\-./~%:@+,;=&?#\[\]{}$()*!]){1,500})(?=\1)""")
PATH_CHARS = re.compile(r"[\w\-./~%:@+,;=&?#\[\]{}$()*!]+")
FILE_ROUTE = re.compile(r"[\w-]+(?:/[\w.-]+)*\.(?:php|aspx?|jspx?|do|action|json|graphql|cgi)(?:\?.*)?", re.I)
API_ROUTE = re.compile(r"(?:api|rest|graphql|v\d{1,2}|auth|oauth2?|admin|internal)/[\w\-./{}$?=&%]+", re.I)
STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|mp[34]|webm)$", re.I)
NOISE_HOSTS = {"w3.org", "schema.org", "json-schema.org", "spec.openapis.org", "spdx.org", "reactjs.org", "react.dev",
               "fb.me"}
# Only the generic links are noise ("https://twitter.com/"). A named account stays: it may be unclaimed.
SOCIAL_HOSTS = {"twitter.com", "x.com", "facebook.com", "instagram.com", "tiktok.com", "youtube.com", "linkedin.com",
                "pinterest.com", "soundcloud.com"}
INTERPOLATION = re.compile(r"\$\{[^{}]*\}")
PARAM_CALL = re.compile(
    r"""(?:searchParams|URLSearchParams|params|formData|query)\w*(?:\([^()]*\))?\.(?:getAll|get|set|append|has|delete)\(\s*["'`]([\w.\[\]-]{1,60})["'`]""",
    re.I)
# Minified code renames these variables (p=new URLSearchParams(x);p.get("next")), so follow the
# variable for a short distance. Names are reused across functions, hence the limit.
PARAM_VAR = re.compile(
    r"""(?<![\w$.])([\w$]{1,40})\s*=\s*(?:new\s+(?:\w{1,20}\.)?(?:URLSearchParams|FormData)\b|new\s+URL\([^()]{0,200}\)\.searchParams\b|[\w$.]{1,80}\.searchParams\b)""")
PARAM_VAR_REACH = 2000
SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")


# --- extraction ---------------------------------------------------------------
def is_random(value: str) -> bool:
    """Shannon entropy check, to skip values such as 'Enter your password'."""
    if len(value) < 12 or not re.search(r"\d", value) or not re.search(r"[A-Za-z]", value):
        return False
    entropy = -sum(n / len(value) * math.log2(n / len(value)) for n in Counter(value).values())
    return entropy >= 3.2


def classify(raw: str) -> str | None:
    """Return a cleaned endpoint, or None when the string is not one."""
    # A nested template leaves an unfinished "${...": keep the part before it.
    value = INTERPOLATION.sub("{var}", raw.replace("\\/", "/")).partition("${")[0].strip()
    path = re.split(r"[?#]", value, maxsplit=1)[0]
    if not PATH_CHARS.fullmatch(value) or STATIC.search(path):
        return None
    if re.match(r"(?:https?|wss?)://", value, re.I) or re.match(r"//[\w-]+\.[\w.-]+", value):
        try:
            host = urlsplit(value).hostname or ""
        except ValueError:
            return None
        site = host.removeprefix("www.")
        if site in NOISE_HOSTS or (site in SOCIAL_HOSTS and "?" not in value and value.endswith((site, "/", "@"))):
            return None
        return value if "." in host or host == "localhost" else None
    if value.startswith(("/", "./", "../", "{var}/")):
        # The rest are fragments of code between two strings, such as '/},{begin:/'.
        ok = re.match(r"(?:\.{0,2}|\{var\})/[\w{:@~%.\[-]", path) and re.search(r"[A-Za-z]", path.replace("{var}", ""))
        return value if ok and not re.search(r"[,;()!]|\}\{", path) else None
    return value if FILE_ROUTE.fullmatch(value) or API_ROUTE.fullmatch(value) else None


def analyse(text: str) -> dict:
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(pos: int) -> int:
        lo, hi = 0, len(line_starts)
        while lo < hi:
            mid = (lo + hi) // 2
            lo, hi = (mid + 1, hi) if line_starts[mid] <= pos else (lo, mid)
        return lo

    endpoints, params, secrets = {}, {}, {}
    for m in STRING.finditer(text):
        found = classify(m.group(2))
        if not found:
            continue
        endpoints.setdefault(found, line(m.start()))
        query = found.partition("?")[2].partition("#")[0]
        for name, _ in parse_qsl(query, keep_blank_values=True):
            if re.fullmatch(r"[\w.\[\]-]{1,60}", name):
                params.setdefault(name, line(m.start()))
    for m in PARAM_CALL.finditer(text):
        params.setdefault(m.group(1), line(m.start()))
    for m in PARAM_VAR.finditer(text):
        call = re.compile(r"""(?<![\w$.])%s\.(?:getAll|get|set|append|has|delete)\(\s*["'`]([\w.\[\]-]{1,60})["'`]"""
                          % re.escape(m.group(1)))
        for c in call.finditer(text, m.end(), m.end() + PARAM_VAR_REACH):
            params.setdefault(c.group(1), line(c.start()))
    for kind, rx in SECRETS.items():
        for m in rx.finditer(text):
            secrets.setdefault(m.group(0), (kind, line(m.start())))
    for m in VALUE.finditer(text):
        value = m.group(2)
        if not is_random(value) or any(value in s or s in value for s in secrets):
            continue
        name = SECRET_NAME.search(text[max(0, m.start() - 80):m.start()])
        if name and not classify(value):
            secrets[value] = (f"Possible secret ({name.group(1)})", line(m.start()))
    return {
        "endpoints": [{"value": v, "line": n} for v, n in endpoints.items()],
        "params": [{"value": v, "line": n} for v, n in params.items()],
        "secrets": [{"type": k, "value": v, "line": n} for v, (k, n) in secrets.items()],
    }


# --- network ------------------------------------------------------------------
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    """Follows redirects itself, so your cookies never reach another origin."""

    def __init__(self, headers, timeout, delay, insecure):
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.opener = build_opener(NoRedirect, HTTPSHandler(context=ctx))
        self.headers, self.timeout, self.delay = headers, timeout, delay
        self.lock, self.next_at = threading.Lock(), 0.0

    def _wait(self):
        if not self.delay:
            return
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_at)
            self.next_at = start + self.delay
        time.sleep(start - now)

    def get(self, url: str, auth_origin: str) -> tuple[str, str]:
        for _ in range(6):
            if urlsplit(url).scheme not in ("http", "https"):
                raise ValueError("only http and https are supported")
            headers = {"User-Agent": f"hunterx.js/{VERSION}", "Accept-Encoding": "gzip"}
            if origin(url) == auth_origin:
                headers.update(self.headers)
            self._wait()
            try:
                with self.opener.open(Request(url, headers=headers), timeout=self.timeout) as r:
                    data = r.read(MAX_BYTES + 1)
                    if r.headers.get("Content-Encoding", "").lower() == "gzip":
                        # bounded, so a tiny file cannot unpack into gigabytes
                        data = zlib.decompressobj(31).decompress(data, MAX_BYTES + 1)
                    if len(data) > MAX_BYTES:
                        raise ValueError("file is larger than 15 MB")
                    return url, data.decode(r.headers.get_content_charset() or "utf-8", "replace")
            except HTTPError as e:
                location = e.headers.get("Location")
                if e.code not in REDIRECTS or not location:
                    raise
                url = urljoin(url, location)
        raise ValueError("too many redirects")


def with_scheme(url: str) -> str:
    """target.com/app.js -> https://target.com/app.js"""
    return url if re.match(r"[a-z][a-z0-9+.-]*://", url, re.I) else "https://" + url.lstrip("/")


def origin(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}".lower()


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.src, self.inline, self._open = [], [], False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self._open = not a.get("src")
            if a.get("src"):
                self.src.append(a["src"])
        elif tag == "link" and a.get("href") and (a.get("as") == "script" or a.get("rel") == "modulepreload"):
            self.src.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._open = False

    def handle_data(self, data):
        if self._open and data.strip():
            self.inline.append(data)


def scan_url(client: Client, url: str, source_maps: bool) -> list[dict]:
    final, text = client.get(url, origin(url))
    results = [{"source": final, **analyse(text)}]
    refs = SOURCE_MAP.findall(text)
    if source_maps and refs and not refs[-1].startswith("data:"):
        map_url = urljoin(final, refs[-1])
        if origin(map_url) == origin(final):
            try:
                data = json.loads(client.get(map_url, origin(url))[1])
                for name, code in zip(data.get("sources") or [], data.get("sourcesContent") or []):
                    if code and "node_modules" not in name:
                        results.append({"source": f"{map_url} -> {name}", **analyse(code)})
            except Exception as e:
                results.append({"source": map_url, "error": describe(e)})
    return results


def page_scripts(client: Client, page: str, extra_hosts: set[str]) -> tuple[list[str], list[dict]]:
    final, html = client.get(page, origin(page))
    parser = Scripts()
    parser.feed(html)
    allowed = {urlsplit(page).hostname, urlsplit(final).hostname} | extra_hosts
    urls, skipped = [], set()
    for src in parser.src:
        u = urljoin(final, src)
        if urlsplit(u).hostname in allowed:
            urls.append(u)
        else:
            skipped.add(urlsplit(u).hostname or u)
    if skipped:
        print(f"[i] {page}: skipped scripts on {', '.join(sorted(skipped))} (use --allow-host)", file=sys.stderr)
    inline = [{"source": f"{final} (inline script {i})", **analyse(t)} for i, t in enumerate(parser.inline, 1)]
    return urls, inline


def describe(e: Exception) -> str:
    return f"HTTP {e.code}" if isinstance(e, HTTPError) else f"{type(e).__name__}: {e}"


# --- output -------------------------------------------------------------------
def mask(value: str) -> str:
    return value if len(value) < 9 else f"{value[:6]}...{value[-2:]} ({len(value)} chars)"


def printable(value) -> str:
    # Target files control this text; keep terminal escape codes out.
    return "".join(c if c.isprintable() else "?" for c in str(value))


def render_one(r: dict, show_secrets: bool) -> str:
    if "error" in r:
        return f"\n[!] {printable(r['source'])}\n    {printable(r['error'])}"
    if not (r["endpoints"] or r["params"] or r["secrets"]):
        return ""
    out = [f"\n[+] {printable(r['source'])}"]
    for key in ("secrets", "endpoints", "params"):
        if r[key]:
            out.append(f"  {key} ({len(r[key])})")
        for item in r[key]:
            value = item["value"] if key != "secrets" or show_secrets else mask(item["value"])
            kind = f"[{item['type']}] " if key == "secrets" else ""
            out.append(f"    {item['line']:>6}  {printable(kind + value)}")
    return "\n".join(out)


def summary(results: list[dict]) -> str:
    ok = [r for r in results if "error" not in r]
    unique = {k: len({i["value"] for r in ok for i in r[k]}) for k in ("endpoints", "params", "secrets")}
    return (f"\nSources: {len(ok)} | endpoints: {unique['endpoints']} | params: {unique['params']} | "
            f"secrets: {unique['secrets']} | errors: {len(results) - len(ok)}")


def render(results: list[dict], show_secrets: bool) -> str:
    return "\n".join(filter(None, [render_one(r, show_secrets) for r in results])) + "\n" + summary(results)


def parse_header(value: str) -> tuple[str, str]:
    name, sep, content = value.partition(":")
    if not sep or not name.strip():
        raise argparse.ArgumentTypeError("use 'Name: value'")
    return name.strip(), content.strip()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hunterx.py", description="Find endpoints, parameters and secrets in JavaScript files.",
                                epilog="Only test targets you are authorised to test.")
    p.add_argument("-u", "-url", "--url", action="append", default=[], help="a JS file URL (repeatable)")
    p.add_argument("-l", "-file", "--list", help="file with one JS URL per line")
    p.add_argument("-p", "--page", action="append", default=[], help="a web page: scan the scripts it loads")
    p.add_argument("-f", "--local", dest="file", action="append", default=[], help="a local JS file or folder")
    p.add_argument("-o", "-out", "--output", help="save results (.json for JSON, otherwise text)")
    p.add_argument("-H", "--header", action="append", default=[], type=parse_header, help="extra header, e.g. 'Cookie: a=b'")
    p.add_argument("-t", "--threads", type=int, default=10, help="parallel downloads (default 10)")
    p.add_argument("--delay", type=float, default=0, help="seconds between requests, for programs with a rate limit")
    p.add_argument("--timeout", type=float, default=15)
    p.add_argument("--allow-host", action="append", default=[], help="also scan scripts on this host (with -p)")
    p.add_argument("--source-maps", action="store_true", help="also read source maps on the same origin")
    p.add_argument("--show-secrets", action="store_true", help="print secrets in full instead of masked")
    p.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--version", action="version", version=VERSION)
    a = p.parse_args(argv)

    urls, results, started = list(a.url), [], time.monotonic()

    def add(batch):  # print each result as soon as it is ready
        results.extend(batch)
        for r in batch:
            text = render_one(r, a.show_secrets)
            if text:
                print(text, flush=True)

    if a.list:
        try:
            lines = Path(a.list).read_text(encoding="utf-8-sig").splitlines()
        except OSError as e:
            p.error(str(e))
        urls += [s.strip() for s in lines if s.strip() and not s.lstrip().startswith("#")]
    if not (urls or a.page or a.file):
        p.error("give at least one of -u, -l, -p or -f")

    client = Client(dict(a.header), a.timeout, max(a.delay, 0), a.insecure)
    urls = [with_scheme(u) for u in urls]
    for page in map(with_scheme, a.page):
        try:
            found, inline = page_scripts(client, page, set(a.allow_host))
            urls += found
            add(inline)
        except Exception as e:
            add([{"source": page, "error": describe(e)}])
    for name in a.file:
        path = Path(name)
        files = [f for f in sorted(path.rglob("*")) if f.suffix in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")] \
            if path.is_dir() else [path]
        for f in files:
            try:
                add([{"source": str(f), **analyse(f.read_text(encoding="utf-8", errors="replace"))}])
            except OSError as e:
                add([{"source": str(f), "error": describe(e)}])

    def job(url):
        try:
            return scan_url(client, url, a.source_maps)
        except Exception as e:
            return [{"source": url, "error": describe(e)}]

    with ThreadPoolExecutor(max(a.threads, 1)) as pool:
        for done in as_completed([pool.submit(job, u) for u in dict.fromkeys(urls)]):
            add(done.result())

    print(summary(results) + f" | {time.monotonic() - started:.1f}s")
    if a.output:
        as_json = a.output.lower().endswith(".json")
        body = json.dumps(results, indent=2, ensure_ascii=False) if as_json else render(results, True)
        Path(a.output).write_text(body + "\n", encoding="utf-8")
        print(f"Saved to {a.output} (secrets are saved in full)")
    return 1 if results and all("error" in r for r in results) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

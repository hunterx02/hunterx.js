#!/usr/bin/env python3
"""hunterx.js - finds endpoints, parameters and secrets in JavaScript files.

Only test targets you are authorised to test.
"""
import argparse
import base64
import bisect
import itertools
import json
import math
import os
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
from urllib.parse import parse_qsl, quote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

VERSION = "0.6.0"
MAX_BYTES = 15 * 1024 * 1024
REDIRECTS = {301, 302, 303, 307, 308}
RETRY = {429, 502, 503, 504}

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
    "npm token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "Shopify token": r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
    "Anthropic key": r"\bsk-ant-[\w-]{20,}",
    "OpenAI key": r"\bsk-[\w-]{16,}T3BlbkFJ[\w-]{16,}",
    "Twilio key": r"\bSK[0-9a-f]{32}\b",
    "Mailgun key": r"\bkey-[0-9a-f]{32}\b",
    "DigitalOcean token": r"\bdo[opr]_v1_[0-9a-f]{64}\b",
    "Telegram bot token": r"\b\d{8,10}:AA[\w-]{33}(?![\w-])",
    "Basic auth": r"\bBasic [A-Za-z0-9+/]{8,}={0,2}",
    "Private key": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    "Credentials in URL": r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@\"'`<>]{1,80}:[^\s/@\"'`<>]{3,80}@[\w.-]+",
}
SECRETS = {name: re.compile(rx) for name, rx in SECRETS.items()}
# name = "value" pairs; the value also has to look random (see is_random).
# Values are matched first, then the name before them: far fewer starting points.
VALUE = re.compile(r"""[:=]\s*(["'`])([^"'`\s]{6,200})\1""")
SECRET_NAME = re.compile(
    r"""([\w-]*(?:api_?-?key|secret|token|passw(?:or)?d|pwd|passphrase|private_?-?key|credential)[\w-]*)["'`]?\s*$""", re.I)
PASSWORD_NAME = re.compile(r"passw(?:or)?d|pwd|passphrase", re.I)

# Matches only strings that hold URL characters. The closing quote is not consumed, so
# a stray quote in minified code (e.g. inside a regex) cannot shift every later match.
STRING = re.compile(r"""(["'`])((?:\$\{[^{}\n]{0,200}\}|\\/|\\u002[fF]|[\w\-./~%:@+,;=&?#\[\]{}$()*!]){1,500})(?=\1)""")
# JSON kept inside a string: "{\"url\":\"/private\"}"
ESCAPED = re.compile(r"""\\(["'])([\w\-./~%:@+,;=&?#\[\]{}$]{1,500})(?=\\\1)""")
PATH_CHARS = re.compile(r"[\w\-./~%:@+,;=&?#\[\]{}$()*!]+")
FILE_ROUTE = re.compile(r"[\w-]+(?:/[\w.-]+)*\.(?:php|aspx?|jspx?|do|action|json|graphql|cgi)(?:\?.*)?", re.I)
API_ROUTE = re.compile(r"(?:api|rest|graphql|v\d{1,2}|auth|oauth2?|admin|internal)/[\w\-./{}$?=&%]+", re.I)
# A relative path such as "users/list" is only trusted as the target of a request.
REQUEST_CALL = re.compile(
    r"""(?:\bfetch\(|\.(?:get|post|put|patch|delete|getJSON|request)\(|\.open\(\s*["'`][A-Za-z]{3,7}["'`]\s*,|\burl\s*:)\s*(["'`])([\w-]+/[\w\-./{}$?=&%:]{0,300})\1""")
MIME = re.compile(r"(?:text|image|audio|video|font|multipart|application|model)/[\w.+-]+", re.I)

# Firebase's error codes look like routes
FIREBASE_CODE = re.compile(r"auth/[a-z]+(?:-[a-z0-9]+)+")

# Strings joined at run time: "/a/"+id+"/b" and "/a/".concat(id,"/b")
EXPR = r"[\w$][\w$.]{0,80}(?:\[[\w$.]{1,40}\]|\([^()\"'`]{0,60}\))?[\w$.]{0,40}"
EXPR += r"|\([^()\"'`]{1,100}\)"  # (a ? b : c)
PIECE = r"""(?:(["'`])((?:\\/|[\w\-./~%:@,;=&?#\[\]$*!{}]){0,300})\1|(""" + EXPR + "))"
PLUS = re.compile(r"\s*\+\s*" + PIECE)
CONCAT_ARG = re.compile(r"\s*" + PIECE + r"\s*([,)])")
EMPTY_CONCAT = re.compile(r"""(["'])\1(?=\.concat\()""")

# Objects whose keys are request parameters
ARG = r"(?:[^{}()\n;]|\$\{[^{}\n]{0,100}\}|\([^()\n;]{0,100}\)|\((?:[^()\n;]|\([^()\n;]{0,60}\)){0,100}\)){1,200}?,\s*"
BODY = re.compile(
    r"""(?:(?:\b(?:body|data)\s*:|=|\.send\(|\.sendBeacon\(""" + ARG + r""")\s*JSON\.stringify\(|new\s+(?:\w{1,20}\.)?URLSearchParams\(|\bparams\s*:|\{\s*json\s*:|\.send\(|\.(?:post|put|patch|getJSON)\(""" + ARG + r""")\s*(?=\{)""")
BODY_VAR = re.compile(r"""(?:\.(?:post|put|patch|getJSON)\(""" + ARG + r"""|(?:\bbody\s*:|\.send\()\s*JSON\.stringify\()([\w$]{1,40})\s*[,)]""")
GET_ARGS = re.compile(r"\.get\(" + ARG + r"(?=\{)")  # $.get(url,{page:1}), but not axios.get(url,{headers:...})
GET_CONFIG = {"params", "headers", "signal", "timeout", "responseType", "withCredentials", "baseURL", "cancelToken",
              "validateStatus", "observe", "context", "cache", "auth", "transformResponse", "optional", "self", "skipSelf"}
# Angular clients made by ng-openapi-gen: e.query("page",t.page,{})
BUILDER = re.compile(r"""\.(?:query|path)\(\s*["'`]([\w.\[\]-]{1,60})["'`]\s*,\s*[\w$]""")
QUERY_PIECE = re.compile(r"""(?:["'`}][?&]|\.send\(\s*["'`])([\w.\[\]-]{1,60})=""")  # url+"?id="+x
DATA = re.compile(r"\bdata\s*:\s*(?=\{)")  # common outside requests, so it needs a url or method beside it
NEAR_REQUEST = re.compile(r"\b(?:url|method)\s*:")
KEY = re.compile(r"""\s*(?:(["'])([\w.\[\]-]{1,60})\1|([\w$]{1,60}))\s*([:,}])""")
STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|mp[34]|webm)$", re.I)
NOISE_HOSTS = {"w3.org", "schema.org", "json-schema.org", "spec.openapis.org", "spdx.org", "reactjs.org", "react.dev",
               "fb.me"}
# Only the generic links are noise ("https://twitter.com/"). A named account stays: it may be unclaimed.
SOCIAL_HOSTS = {"twitter.com", "x.com", "facebook.com", "instagram.com", "tiktok.com", "youtube.com", "linkedin.com",
                "pinterest.com", "soundcloud.com"}
INTERPOLATION = re.compile(r"\$\{[^{}]*\}")
PARAM_CALL = re.compile(
    r"""(?:searchParams|URLSearchParams|params|formData|query)\w*(?:\([^()]*\))?\)?\.(?:getAll|get|set|append|has|delete)\(\s*["'`]([\w.\[\]-]{1,60})["'`]""",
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
    # hex uses few letters, so its entropy is lower even when it is random
    return entropy >= (2.8 if len(value) >= 20 and re.fullmatch(r"[0-9a-fA-F-]+", value) else 3.2)


def is_basic_auth(value: str) -> bool:
    """'Basic Authentication' is text; 'Basic dXNlcjpwYXNz' decodes to user:pass."""
    try:
        text = base64.b64decode(value.split()[1], validate=True).decode()
    except ValueError:
        return False
    return ":" in text and text.isprintable()


def join_pieces(text: str, value: str, pos: int) -> tuple[str, int]:
    """Follow + and .concat() after the string that closes at pos."""
    for _ in range(30):
        if text.startswith(".concat(", pos):
            pos += len(".concat(")
            while m := CONCAT_ARG.match(text, pos):
                value += m.group(2) if m.group(1) else "{var}"
                pos = m.end()
                if m.group(4) == ")":
                    break
            else:
                break
        elif m := PLUS.match(text, pos):
            value += m.group(2) if m.group(1) else "{var}"
            pos = m.end()
        else:
            break
    return value, pos


def object_keys(text: str, pos: int) -> tuple[list[tuple[str, int]], int]:
    """Top-level keys of the object literal that opens at pos."""
    keys, depth, expect, end = [], 0, False, min(len(text), pos + 4000)
    while pos < end:
        c = text[pos]
        if expect:
            expect = False
            m = KEY.match(text, pos)
            if m:
                keys.append((m.group(2) or m.group(3), pos))
                pos = m.end(4) - 1
                continue
        if c in "\"'`":
            pos += 1
            while pos < end and text[pos] != c:
                pos += 2 if text[pos] == "\\" else 1
        elif c in "{[(":
            depth += 1
            expect = depth == 1
        elif c in "}])":
            depth -= 1
            if depth <= 0:
                break
        elif c == "," and depth == 1:
            expect = True
        pos += 1
    return keys, pos


def classify(raw: str) -> str | None:
    """Return a cleaned endpoint, or None when the string is not one."""
    # A nested template leaves an unfinished "${...": keep the part before it.
    value = INTERPOLATION.sub("{var}", re.sub(r"\\/|\\u002f", "/", raw, flags=re.I)).partition("${")[0].strip()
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
        if "{var}" in host and "." not in host:  # "https://"+host+"/path"
            return value if re.search(r"/[A-Za-z]{2}", path[8:].replace("{var}", "")) else None
        return value if "." in host or host == "localhost" else None
    if value.startswith(("/", "./", "../", "{var}/")):
        # The rest are fragments of code between two strings, such as '/},{begin:/'.
        ok = re.match(r"(?:\.{0,2}|\{var\})/[\w{:@~%.\[-]", path) and re.search(r"[A-Za-z]", path.replace("{var}", ""))
        return value if ok and not re.search(r"[,;()!]|\}\{", path) else None
    return value if FILE_ROUTE.fullmatch(value) or API_ROUTE.fullmatch(value) else None


def extract(text: str) -> dict:
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(pos: int) -> int:
        lo, hi = 0, len(line_starts)
        while lo < hi:
            mid = (lo + hi) // 2
            lo, hi = (mid + 1, hi) if line_starts[mid] <= pos else (lo, mid)
        return lo

    endpoints, params, secrets = {}, {}, {}
    strings, joined_until = [], 0
    firebase = "auth/network-request-failed" in text
    budget = 5 * len(text) + 100_000  # keeps hostile files from being scanned over and over

    def add_keys(pos: int) -> None:
        nonlocal budget
        if budget > 0:
            keys, stop = object_keys(text, pos)
            budget -= stop - pos
            for name, at in keys:
                if name != "json":  # ky.post(url,{json:{...}}): the inner object holds the parameters
                    params.setdefault(name, line(at))

    starts = sorted([(m.start(), m.end(), "") for m in EMPTY_CONCAT.finditer(text)]
                    + [(m.start(), m.end() + 1, m.group(2)) for m in STRING.finditer(text)])
    for start, end, value in starts:
        if start < joined_until:
            continue  # already part of a longer endpoint
        if not value or re.match(r"\\?/|\.{1,2}/|https?:|wss?:|\$\{", value):
            whole, stop = join_pieces(text, value, end)
            if stop > end and classify(whole):
                value, joined_until = whole, stop
        strings.append((start, classify(value)))
    for m in REQUEST_CALL.finditer(text):
        if not MIME.fullmatch(m.group(2)):
            whole, _ = join_pieces(text, m.group(2), m.end())
            strings.append((m.start(1), (classify("/" + whole) or "")[1:]))
    for m in ESCAPED.finditer(text):
        strings.append((m.start(), classify(m.group(2))))
    for start, found in strings:
        if not found or (firebase and FIREBASE_CODE.fullmatch(found)):
            continue
        endpoints.setdefault(found, line(start))
        query = found.partition("?")[2].partition("#")[0]
        for name, _ in parse_qsl(query, keep_blank_values=True):
            if re.fullmatch(r"[\w.\[\]-]{1,60}", name):
                params.setdefault(name, line(start))
    for m in BODY.finditer(text):
        add_keys(m.end())
    for m in GET_ARGS.finditer(text):
        if budget > 0:
            keys, stop = object_keys(text, m.end())
            budget -= stop - m.end()
            if not GET_CONFIG & {name for name, _ in keys}:
                for name, at in keys:
                    params.setdefault(name, line(at))
    for m in BODY_VAR.finditer(text):  # p={id:1};axios.post(url,p)
        before = text[max(0, m.start() - 1500):m.start()]
        made = [x for x in re.finditer(r"(?<![\w$.])" + re.escape(m.group(1)) + r"\s*=\s*(?=\{)", before)]
        if made:
            add_keys(m.start() - len(before) + made[-1].end())
    for m in DATA.finditer(text):
        if NEAR_REQUEST.search(text[max(0, m.start() - 200):m.start()]):
            add_keys(m.end())
        elif budget > 0:
            _, stop = object_keys(text, m.end())
            budget -= stop - m.end()
            if NEAR_REQUEST.search(text[stop:stop + 200]):
                add_keys(m.end())
    for m in BUILDER.finditer(text):
        params.setdefault(m.group(1), line(m.start()))
    for m in QUERY_PIECE.finditer(text):
        if m.group(1) != "module.exports":  # {}?module.exports=e
            params.setdefault(m.group(1), line(m.start()))
    for m in PARAM_CALL.finditer(text):
        if m.group(1) != "module.exports":
            params.setdefault(m.group(1), line(m.start()))
    for m in PARAM_VAR.finditer(text):
        call = re.compile(r"""(?<![\w$.])%s\.(?:getAll|get|set|append|has|delete)\(\s*["'`]([\w.\[\]-]{1,60})["'`]"""
                          % re.escape(m.group(1)))
        for c in call.finditer(text, m.end(), m.end() + PARAM_VAR_REACH):
            params.setdefault(c.group(1), line(c.start()))
    for kind, rx in SECRETS.items():
        for m in rx.finditer(text):
            if kind == "Basic auth" and not is_basic_auth(m.group(0)):
                continue
            secrets.setdefault(m.group(0), (kind, line(m.start())))
    for m in VALUE.finditer(text):
        value = m.group(2)
        random = is_random(value)
        if not (random or (len(value) < 12 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value))):
            continue
        name = SECRET_NAME.search(text[max(0, m.start() - 80):m.start()])
        if not name or not (random or PASSWORD_NAME.search(name.group(1))):
            continue
        if not classify(value) and not any(value in s or s in value for s in secrets):
            secrets[value] = (f"Possible secret ({name.group(1)})", line(m.start()))
    return {
        "endpoints": [{"value": v, "line": n} for v, n in endpoints.items()],
        "params": [{"value": v, "line": n} for v, n in params.items()],
        "secrets": [{"type": k, "value": v, "line": n} for v, (k, n) in secrets.items()],
    }


# --- deeper analysis (--analyze) ------------------------------------------------
METHODS = "get|post|put|patch|delete"
HTTP_CALL = re.compile(r"""(?:\.(%s)|\b(fetch))\(\s*(?:[\w$][\w$.]{0,80}\s*\+\s*){0,3}(["'`])((?:\$\{[^{}\n]{0,200}\}|[^"'`\\\s]){0,300})\3""" % METHODS)
XHR_OPEN = re.compile(r"""\.open\(\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]\s*,\s*(?:[\w$][\w$.]{0,80}\s*\+\s*){0,3}(["'`])([^"'`\\\s]{1,300})\2""", re.I)
URL_KEY = re.compile(r"""\burl\s*:\s*(?:[\w$][\w$.]{0,80}\s*\+\s*){0,3}(["'`])((?:\$\{[^{}\n]{0,200}\}|[^"'`\\\s]){1,300})\1""")
METHOD_KEY = re.compile(r"""\b(?:method|type)\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]""", re.I)
OPENAPI_CALL = re.compile(r"""(?<![\w$])([\w$]{1,40})\.PATH,\s*["'](\w+)["']\)""")  # ng-openapi-gen
SINKS = {
    "HTML written from a variable": r"""\.(?:inner|outer)HTML\s*\+?=(?!=)\s*(?!["'`][^"'`]{0,300}["'`]\s*[;,)}])""",
    "insertAdjacentHTML": r"\.insertAdjacentHTML\(",
    "document.write": r"\bdocument\.write(?:ln)?\(",
    "React raw HTML": r"\bdangerouslySetInnerHTML\s*:",
    "Angular sanitizer bypass": r"\.bypassSecurityTrust\w+\(",
    "iframe srcdoc": r"\.srcdoc\s*=(?!=)",
    "Code run from a string": r"(?<![\w$.])eval\(|\bnew Function\(",
    "Message listener": r"""\baddEventListener\(\s*["'`]message["'`]|\.onmessage\s*=(?!=)""",
    "postMessage to any site": r"""\.postMessage\([^;]{0,200}?,\s*["'`]\*["'`]""",
    "Page address set from a variable": r"""(?:(?<![\w$."'`])location|\b(?:window|document|self|top|parent)\.location|\blocation\.href)(?:\.href)?\s*=(?!=)\s*(?!["'`])[\w$(]|\blocation\.(?:assign|replace)\(\s*(?!["'`])""",
}
SINKS = {name: re.compile(rx) for name, rx in SINKS.items()}
ROLE = re.compile(r"""["'`](ROLE_[A-Z][A-Z0-9_]+|[A-Z][A-Z0-9_]*_ADMIN(?:_[A-Z]+)*|(?:SUPER_?)?ADMIN(?:_[A-Z]+)*|(?:super|site|org|system)[_-]?admin)["'`]""")
STORAGE = re.compile(r"""\b(local|session)Storage\.(set|get)Item\(\s*["'`]([\w.:@-]{1,80})["'`]""")
CHUNK_ID = re.compile(r"(?<![\w$.])[\w$]{1,3}\.e\((\d{1,6})\)")
CHUNK_MAP = re.compile(r"""\{((?:["']?[\w-]+["']?:["'][\w.-]+["'],?){1,2000})\}\[\w+\]\s*\+\s*["']([\w.-]*\.js)["']""")
CHUNK_PREFIX = re.compile(r"""(?:return|=>)\s*["']((?:[\w.-]+/)+)["']\s*\+""")
LAZY_IMPORT = re.compile(r"""\bimport\(\s*["'`](\.{1,2}/[\w./-]+\.m?js)["'`]""")
MAX_FOLLOWED = 300
# Text found beside risky-looking code inside well-known libraries
LIBRARY = re.compile(
    r"""silentRefresh|sessionCheck|ngx-oauth2-oidc|inertDocument|ngItemLabel|htmlPrefilter|\.cleanData\(|_maybeSanitize|"""
    r"""elementInTemplate|MessageChannel|eval\("require"\)|__tcfapi|checkOrigin=|importScripts|sizzle|createHTMLDocument|"""
    r"""namespaceURI|openUri=""", re.I)

# What to look at first. Every rule reads the request list only: these are leads, not findings.
ID_PART = re.compile(r"\{[^}]*\}|/:\w+")
LEADS = [
    ("Password reset and account access",
     "Use two accounts of your own. Is the token tied to its user, used once, and does it expire?",
     lambda e: re.search(r"passw|forgot|reset|\botp\b|mfa|2fa|activate-|invit|validate-?token|verify", e["path"], re.I)),
    ("Changing users, roles or settings",
     "With a low-privilege account of your own: is it refused? Can you change your own role or organisation?",
     lambda e: e["method"] != "GET" and re.search(
         r"/(?:users?|members?|roles?|permissions?|organi[sz]ations?|propert(?:y|ies)|config\w*|settings?|admin)\b", e["path"], re.I)),
    ("The server may connect somewhere (SSRF)",
     "Can you choose the address? Check that the program allows this test, and use a server of your own.",
     lambda e: re.search(r"webhook|proxy|/s?ftp\b|smtp|ldap|/ping\b|fetch-?url|import-?url", e["path"], re.I)
     or any(re.fullmatch(r"(?:\w*_)?(?:url|uri|host|hostname|webhook|endpoint)", p, re.I) for p in e["params"])),
    ("File upload and import",
     "Are the type, size and content checked? Try XML and SVG files, and names with ../",
     lambda e: e["method"] in ("POST", "PUT", "PATCH") and re.search(r"upload|import|attachment|avatar|/files?\b|pdf-template", e["path"], re.I)),
    ("Exports and bulk downloads",
     "Does the export hold only your own data? Mix in one id from your second account.",
     lambda e: e["method"] == "GET" and re.search(r"export|download|excel|\bcsv\b|/pdfs\b|/zip\b", e["path"], re.I)),
    ("Someone else's data (IDOR)",
     "Open each one with the id of an item from your second account, in another organisation if there is one.",
     lambda e: e["method"] == "GET" and ID_PART.search(e["path"]) and not re.match(r"\.{1,2}/", e["path"])),
    ("GET requests that seem to change something",
     "If the site logs in with cookies, check for CSRF.",
     lambda e: e["method"] == "GET" and re.search(
         r"[/-](?:delete|remove|enable|disable|lock|unlock|send|approve|cancel|activate|deactivate|logout)(?:[/-]|$)", e["path"], re.I)),
    ("Internal and admin areas",
     "Open them logged out, then with a normal account.",
     lambda e: re.search(r"/(?:admin\w*|internal|debug|actuator|swagger|api-docs|graphql|metrics|console)\b", e["path"], re.I)),
]
VALUABLE = re.compile(r"user|account|attachment|file|invoice|payment|contract|order|address|customer|message|sftp|profile|patient", re.I)
CHUNK_NAME = re.compile(r"""\b(\d{1,6})\s*===?\s*\w+\s*\?\s*["']([\w-]+)["']""")


def analyse_deep(text: str) -> dict:
    """What each request does, and the places worth reading by hand."""
    starts = [m.end() for m in re.finditer("\n", text)]

    def where(pos: int) -> dict:
        n = bisect.bisect_right(starts, pos)
        return {"line": n + 1, "column": pos - (starts[n - 1] if n else 0) + 1}

    api, budget = {}, 5 * len(text) + 100_000

    def keys_at(pos: int) -> tuple[list[str], int]:
        nonlocal budget
        if budget <= 0:
            return [], pos
        keys, stop = object_keys(text, pos)
        budget -= stop - pos
        return [name for name, _ in keys], stop

    def add(method: str, raw: str, pos: int, names: list[str]) -> None:
        path = classify(raw)
        if not path and re.match(r"[\w-]+/", raw) and not MIME.fullmatch(raw):
            path = (classify("/" + raw) or "")[1:]
        if path:
            entry = api.setdefault((method.upper(), path), {"method": method.upper(), "path": path, "params": [], **where(pos)})
            query = [n for n, _ in parse_qsl(path.partition("?")[2], keep_blank_values=True)]
            entry["params"] += [n for n in dict.fromkeys(query + names) if n not in entry["params"] and n != "{var}"]

    def names_from_variable(pos: int) -> list[str]:
        """f=new FormData;f.append("a",1);post(url,f) and p={a:1};post(url,p)"""
        arg = re.compile(r"\s*,\s*([\w$]{1,40})\s*[,)]").match(text, pos)
        if not arg:
            return []
        name, start = r"(?<![\w$.])" + re.escape(arg.group(1)), max(0, pos - 2000)
        before = text[start:pos]
        made = list(re.finditer(name + r"\s*=\s*(?:(new\s+(?:FormData|URLSearchParams)\b)|(?=\{))", before))
        if not made:
            return []
        if made[-1].group(1):
            used = re.compile(name + r"""\.(?:append|set)\(\s*["'`]([\w.\[\]-]{1,60})["'`]""")
            return [m.group(1) for m in used.finditer(before, made[-1].end())]
        return keys_at(start + made[-1].end())[0]

    for m in HTTP_CALL.finditer(text):
        raw, stop = join_pieces(text, m.group(4), m.end())
        method, names = m.group(1) or "get", []
        if after := re.compile(r"\s*,\s*(?=\{)").match(text, stop):
            keys, end = keys_at(after.end())
            options = text[after.end():end]
            if m.group(2):
                found = METHOD_KEY.search(options)
                method = found.group(1) if found else "get"
            if m.group(1) in ("post", "put", "patch"):
                names = keys
            elif inner := re.search(r"\bparams\s*:\s*(?=\{)|JSON\.stringify\(\s*(?=\{)", options):
                names = keys_at(after.end() + inner.end())[0]
            elif m.group(1) == "get" and not GET_CONFIG & set(keys):
                names = keys
        elif m.group(1) in ("post", "put", "patch"):
            names = names_from_variable(stop)
        add(method, raw, m.start(), names)
    for m in XHR_OPEN.finditer(text):
        add(m.group(1), join_pieces(text, m.group(3), m.end())[0], m.start(), [])
    for m in URL_KEY.finditer(text):
        raw, stop = join_pieces(text, m.group(2), m.end())
        near = text[stop:stop + 250]
        found = METHOD_KEY.search(near) or METHOD_KEY.search(text[max(0, m.start() - 60):m.start()])
        data = re.search(r"\b(?:data|params)\s*:\s*(?:JSON\.stringify\(\s*)?(?=\{)", near)
        add(found.group(1) if found else "get", raw, m.start(), keys_at(stop + data.end())[0] if data else [])
    path_of: dict[str, list[tuple[int, str]]] = {}
    for m in re.finditer(r"""(?<![\w$])([\w$]{1,40})\.PATH\s*=\s*["']([^"']{1,300})["']""", text):
        path_of.setdefault(m.group(1), []).append((m.start(), m.group(2)))
    for m in OPENAPI_CALL.finditer(text):
        path = next((p for at, p in path_of.get(m.group(1), []) if at > m.end()), None)  # set after the function
        if path:
            call = text[m.end():m.end() + 3000].partition(".request(")[0]
            names = [x.group(1) for x in re.finditer(r"""\.query\(\s*["']([^"']+)["']""", call)]
            add(m.group(2), path, m.start(), names + (["(body)"] if ".body(" in call else []))

    notes = []
    for kind, rx in SINKS.items():
        for m in itertools.islice(rx.finditer(text), 500):
            label = kind
            if kind == "Message listener" and ".origin" not in text[m.start():m.start() + 600]:
                label += " (no origin check seen nearby)"
            snippet = " ".join(text[max(0, m.start() - 60):m.end() + 80].split())
            known = bool(LIBRARY.search(text[max(0, m.start() - 700):m.end() + 700]))
            notes.append({"type": label, "value": snippet, "library": known, **where(m.start())})
    roles = {}
    for m in ROLE.finditer(text):
        roles.setdefault(m.group(1), {"value": m.group(1), **where(m.start())})
    storage = {}
    for m in STORAGE.finditer(text):
        storage.setdefault(f"{m.group(1)}Storage: {m.group(3)}", {"value": f"{m.group(1)}Storage: {m.group(3)}", **where(m.start())})
    files = []
    for m in CHUNK_MAP.finditer(text):
        before = text[max(0, m.start() - 3000):m.start()]
        names = dict(CHUNK_NAME.findall(before))
        folder = [p.group(1) for p in CHUNK_PREFIX.finditer(before)][-1:]
        for key, digest in re.findall(r"""["']?([\w-]+)["']?:["']([\w.-]+)["']""", m.group(1)):
            files.append(f"{folder[0] if folder else ''}{names.get(key, key)}.{digest}{m.group(2)}")
    return {"api": sorted(api.values(), key=lambda e: (e["path"], e["method"])), "review": notes,
            "roles": list(roles.values()), "storage": list(storage.values()),
            "chunk_ids": sorted({int(x) for x in CHUNK_ID.findall(text)}), "chunk_files": list(dict.fromkeys(files)),
            "imports": list(dict.fromkeys(LAZY_IMPORT.findall(text)))}


# --- network ------------------------------------------------------------------
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    """Sends your headers only to origins you named (-u, -l, -p), never to ones a page or redirect leads to."""

    def __init__(self, headers, timeout, delay, insecure, trusted):
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.opener = build_opener(NoRedirect, HTTPSHandler(context=ctx))
        self.headers, self.timeout, self.delay = headers, timeout, delay
        self.lock, self.next_at = threading.Lock(), 0.0
        self.trusted = {origin(u) for u in trusted} - {""}
        # http://target -> https://target is the same site, only safer
        self.trusted |= {"https" + o[4:] for o in self.trusted if re.fullmatch(r"http://[^:]+", o)}
        self.noted = set()

    def _headers(self, url: str) -> dict:
        headers = {"User-Agent": f"hunterx.js/{VERSION}", "Accept-Encoding": "gzip"}
        site = origin(url)
        if site in self.trusted:
            headers.update(self.headers)
        elif self.headers:
            with self.lock:
                new = site not in self.noted
                self.noted.add(site)
            if new:
                note(f"your headers were not sent to {site}")
        return headers

    def _wait(self):
        if not self.delay:
            return
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_at)
            self.next_at = start + self.delay
        time.sleep(start - now)

    def _read(self, response) -> bytes:
        """The socket timeout restarts with every byte, so also limit the total time."""
        chunks, size, deadline = [], 0, time.monotonic() + self.timeout * 4
        while size <= MAX_BYTES and (chunk := response.read1(65536)):
            chunks.append(chunk)
            size += len(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("download is too slow")
        return b"".join(chunks)

    def get(self, url: str) -> tuple[str, str]:
        redirects = retries = 0
        while redirects <= 5:
            if urlsplit(url).scheme not in ("http", "https"):
                raise ValueError("only http and https are supported")
            url = quote(url, safe="%/:=&?~#+!$,;'@()*[]")  # spaces and non-ASCII characters
            self._wait()
            try:
                with self.opener.open(Request(url, headers=self._headers(url)), timeout=self.timeout) as r:
                    data = self._read(r)
                    encoding = r.headers.get("Content-Encoding", "identity").strip().lower()
                    if encoding in ("gzip", "x-gzip"):
                        # bounded, so a tiny file cannot unpack into gigabytes
                        data = zlib.decompressobj(31).decompress(data, MAX_BYTES + 1)
                    elif encoding not in ("identity", ""):
                        raise ValueError(f"unsupported compression: {printable(encoding)}")
                    if len(data) > MAX_BYTES:
                        raise ValueError("file is larger than 15 MB")
                    try:
                        return url, data.decode(r.headers.get_content_charset() or "utf-8", "replace")
                    except LookupError:  # the server named a charset that does not exist
                        return url, data.decode("utf-8", "replace")
            except HTTPError as e:
                location = e.headers.get("Location")
                if e.code in RETRY and retries < 2:
                    retries += 1
                    wait = e.headers.get("Retry-After") or ""
                    time.sleep(min(int(wait), 10) if wait.isdecimal() else retries)
                elif e.code in REDIRECTS and location:
                    redirects += 1
                    url = urljoin(url, location)
                else:
                    raise
        raise ValueError("too many redirects")


def note(text: str) -> None:
    print(f"[i] {printable(text)}", file=sys.stderr)


def with_scheme(url: str) -> str:
    """target.com/app.js -> https://target.com/app.js"""
    return url if re.match(r"[a-z][a-z0-9+.-]*://", url, re.I) else "https://" + url.lstrip("/")


def origin(url: str) -> str:
    try:
        u = urlsplit(url)
    except ValueError:  # e.g. "http://[bad"
        return ""
    return f"{u.scheme}://{u.netloc}".lower()


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.src, self.inline, self.base, self._open = [], [], "", False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self._open = not a.get("src")
            if a.get("src"):
                self.src.append(a["src"])
        elif tag == "base" and a.get("href") and not self.base:
            self.base = a["href"]
        elif tag == "link" and a.get("href") and (a.get("as") == "script" or a.get("rel") == "modulepreload"):
            self.src.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._open = False

    def handle_data(self, data):
        if self._open and data.strip():
            self.inline.append(data)


def scan_url(client: Client, url: str, source_maps: bool, analyse=extract) -> list[dict]:
    final, text = client.get(url)
    if re.match(r"\s*<(?:!doctype|html)", text, re.I):
        return [{"source": final, "error": "this is an HTML page, not JavaScript (login or error page?)"}]
    results = [{"source": final, **analyse(text)}]
    refs = SOURCE_MAP.findall(text)
    if not source_maps or not refs:
        return results
    inline = refs[-1].startswith("data:")
    map_url = f"{final} (inline map)" if inline else urljoin(final, refs[-1])
    if not inline and origin(map_url) != origin(final):
        return results
    try:
        if inline:
            raw = base64.b64decode(refs[-1].partition(",")[2]).decode("utf-8", "replace")
        else:
            raw = client.get(map_url)[1]
        data = json.loads(re.sub(r"^\)\]\}'[^\n]*\n", "", raw))
        for part in [data] + [x.get("map") or {} for x in data.get("sections") or []]:
            for name, code in zip(part.get("sources") or [], part.get("sourcesContent") or []):
                if isinstance(code, str) and "node_modules" not in str(name):
                    results.append({"source": f"{map_url} -> {name}", **analyse(code)})
    except Exception as e:
        results.append({"source": map_url, "error": describe(e)})
    return results


def page_scripts(client: Client, page: str, extra_hosts: set[str], analyse=extract) -> tuple[list[str], list[dict]]:
    final, html = client.get(page)
    parser = Scripts()
    parser.feed(html)
    allowed = {urlsplit(page).hostname, urlsplit(final).hostname} | extra_hosts
    urls, skipped = [], set()
    for src in parser.src:
        u = urljoin(urljoin(final, parser.base), src)
        if urlsplit(u).hostname in allowed:
            urls.append(u)
        else:
            skipped.add(urlsplit(u).hostname or u)
    if skipped:
        note(f"{page}: skipped scripts on {', '.join(sorted(skipped))} (use --allow-host)")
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
    deep = r.get("analysis")
    if not (r["endpoints"] or r["params"] or r["secrets"] or deep and any(deep.values())):
        return ""
    out = [f"\n[+] {printable(r['source'])}"]
    known = {e["path"] for e in deep["api"]} if deep else set()
    for key in ("secrets", "endpoints", "params"):
        items = [i for i in r[key] if key != "endpoints" or i["value"] not in known]
        if items:
            out.append(f"  {'other endpoints' if key == 'endpoints' and known else key} ({len(items)})")
        for item in items:
            value = item["value"]
            if not show_secrets:  # an endpoint can contain a secret too, e.g. /cb?token=...
                for secret in r["secrets"]:
                    value = value.replace(secret["value"], mask(secret["value"]))
            kind = f"[{item['type']}] " if key == "secrets" else ""
            out.append(f"    {item['line']:>6}  {printable(kind + value)}")
    text = "\n".join(out + (render_deep(deep) if deep else []))
    if not show_secrets:
        for secret in r["secrets"]:
            text = text.replace(printable(secret["value"]), mask(printable(secret["value"])))
    return text


def render_deep(deep: dict) -> list[str]:
    out = []
    if deep["api"]:
        out.append(f"  requests ({len(deep['api'])})")
        for e in deep["api"]:
            names = f"   [{', '.join(e['params'])}]" if e["params"] else ""
            out.append(f"    {e['method']:<6}  {printable(e['path'] + names)}")
    notes = [n for n in deep["review"] if not n["library"]]
    hidden = len(deep["review"]) - len(notes)
    if notes or hidden:
        out.append(f"  worth reading by hand, not confirmed bugs ({len(notes)})"
                   + (f"   + {hidden} in known libraries, only in -o results.json" if hidden else ""))
        groups: dict[str, list[dict]] = {}
        for n in notes:
            groups.setdefault(n["type"], []).append(n)
        for kind, items in groups.items():
            out.append(f"    {kind} ({len(items)})")
            out += [f"      {n['line']}:{n['column']}  {printable(n['value'])}" for n in items[:5]]
            if len(items) > 5:
                out.append(f"      ... {len(items) - 5} more, all of them in -o results.json")
    for key, title in (("roles", "roles"), ("storage", "browser storage")):
        if deep[key]:
            out.append(f"  {title} ({len(deep[key])})")
            out += [f"    {printable(i['value'])}" for i in deep[key]]
    return out


def leads(results: list[dict]) -> str:
    """The requests worth testing first, from every scanned file together."""
    merged: dict[tuple[str, str], dict] = {}
    for r in results:
        for e in r.get("analysis", {}).get("api", []):
            seen = merged.setdefault((e["method"], e["path"]), {**e, "params": []})
            seen["params"] += [p for p in e["params"] if p not in seen["params"]]
    out, number = [], 0
    for title, how, rule in LEADS:
        hits = [e for e in merged.values() if rule(e)]
        if not hits:
            continue

        def takes_over(e):  # a reset token and a user id in one request
            names = " ".join(e["params"]).lower()
            return title.startswith("Password") and "token" in names and re.search(r"user|email|login|account", names)
        hits.sort(key=lambda e: (not takes_over(e), not VALUABLE.search(e["path"]), e["path"]))
        if "IDOR" in title:  # one request for each kind of item first
            kinds: dict[str, int] = {}
            for e in hits:
                kind = ID_PART.split(e["path"])[0]
                e["turn"] = kinds[kind] = kinds.get(kind, 0) + 1
            hits.sort(key=lambda e: e["turn"])
        number += 1
        out += [f"\n  {number}. {title} ({len(hits)})", f"     {how}"]
        for e in hits[:10]:
            mark = "  <-- token and user id sent together: does the server check that they match?" if takes_over(e) else ""
            names = f"   [{', '.join(e['params'][:8])}]" if e["params"] else ""
            out.append(printable(f"       {e['method']:<6} {e['path']}{names}{mark}"))
        if len(hits) > 10:
            out.append(f"       ... {len(hits) - 10} more")
    if not out:
        return ""
    return ("\n" + "=" * 70 + "\nWHERE TO START (leads from the code, not confirmed vulnerabilities)\n" + "=" * 70
            + "\n".join(out)
            + "\n\n  Only use your own accounts and data. Requests that delete, send or approve can affect real people.")


def later_files(result: dict) -> list[str]:
    """Addresses of the files that a scanned script loads later, on its own origin."""
    source = result["source"].split(" ")[0]
    deep, found = result.get("analysis"), []
    if not deep or not origin(source).startswith("http"):
        return []
    here = urljoin(source, ".")
    for f in deep["chunk_files"]:
        folder = f.rpartition("/")[0]
        found.append(urljoin(here, f.split("/")[-1] if folder and here.endswith(f"/{folder}/") else f))
    found += [urljoin(source, f) for f in deep["imports"]]
    return [u for u in found if origin(u) == origin(source)]


def missing_files(results: list[dict]) -> str:
    """JS files that the scanned code loads later and that were not scanned."""
    deep = [r["analysis"] for r in results if "analysis" in r]
    files = dict.fromkeys(f for d in deep for f in d["chunk_files"])
    seen = " ".join(r["source"] for r in results)
    left = [f for f in files if f.split("/")[-1] not in seen]
    if left:
        return f"\n[i] Loaded later by the site, not scanned yet ({len(left)}):\n" + "\n".join(f"    {printable(f)}" for f in left)
    ids = sorted({i for d in deep for i in d["chunk_ids"]})
    if ids and not files:
        return (f"\n[i] The site loads {len(ids)} more files later (chunk {', '.join(map(str, ids))}). "
                "Scan its runtime*.js file too, to get their names.")
    return ""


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
    if not value.isprintable() or not value.isascii():
        raise argparse.ArgumentTypeError("headers can only hold plain English characters, on one line")
    return name.strip(), content.strip()


def positive(value: str) -> float:
    number = float(value)
    if not 0 < number < 100000:
        raise ValueError
    return number


def read_list(path: str) -> list[str]:
    raw = Path(path).read_bytes()
    # PowerShell's > writes UTF-16
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    if "\0" in text or "\ufffd" in text:
        raise ValueError(f"{path} is not a text file")
    return [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith("#")]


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
    p.add_argument("--timeout", type=positive, default=15)
    p.add_argument("--allow-host", action="append", default=[], help="also scan scripts on this host (with -p)")
    p.add_argument("-a", "--analyze", action="store_true",
                   help="explain what to test first; also scans the files that the site loads later")
    p.add_argument("--no-follow", action="store_true", help="with --analyze: do not download the files that scripts load later")
    p.add_argument("--source-maps", action="store_true", help="also read source maps on the same origin")
    p.add_argument("--show-secrets", action="store_true", help="print secrets in full instead of masked")
    p.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--version", action="version", version=VERSION)
    a = p.parse_args(argv)

    urls, results, started = list(a.url), [], time.monotonic()

    def analyse(text: str) -> dict:
        found = extract(text)
        return {**found, "analysis": analyse_deep(text)} if a.analyze else found

    def add(batch):  # print each result as soon as it is ready
        results.extend(batch)
        for r in batch:
            text = render_one(r, a.show_secrets)
            if text:
                print(text, flush=True)

    if a.list:
        try:
            urls += read_list(a.list)
        except (OSError, ValueError) as e:
            p.error(str(e))
    if not (urls or a.page or a.file):
        p.error("give at least one of -u, -l, -p or -f")

    if a.output and (Path(a.output).is_dir() or not Path(a.output).absolute().parent.is_dir()):
        p.error(f"cannot write to {a.output}")

    urls = [with_scheme(u) for u in urls]
    pages = [with_scheme(u) for u in a.page]
    client = Client(dict(a.header), a.timeout, max(a.delay, 0), a.insecure, urls + pages)
    for page in pages:
        try:
            found, inline = page_scripts(client, page, set(a.allow_host), analyse)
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
            return scan_url(client, url, a.source_maps, analyse)
        except Exception as e:
            return [{"source": url, "error": describe(e)}]

    pool, stopped = ThreadPoolExecutor(max(a.threads, 1)), False
    follow = a.analyze and not a.no_follow
    todo, seen, checked, followed = list(dict.fromkeys(urls)), set(urls), 0, 0
    try:
        while todo:
            for done in as_completed([pool.submit(job, u) for u in todo]):
                add(done.result())
            todo = []
            if follow:
                for result in results[checked:]:
                    todo += [u for u in later_files(result) if u not in seen and not seen.add(u)]
                checked = len(results)
                todo = todo[:max(0, MAX_FOLLOWED - followed)]
                followed += len(todo)
                if todo:
                    note(f"found {len(todo)} more files that the site loads later, scanning them (--no-follow to skip)")
    except KeyboardInterrupt:
        stopped = True
        note("stopped, keeping what was found so far")
    pool.shutdown(wait=False, cancel_futures=True)

    if a.analyze:
        for text in (missing_files(results), leads(results)):
            if text:
                print(text)
    print(summary(results) + f" | {time.monotonic() - started:.1f}s")
    if a.output:
        as_json = a.output.lower().endswith(".json")
        body = json.dumps(results, indent=2, ensure_ascii=False) if as_json else render(results, True) + (leads(results) if a.analyze else "")
        Path(a.output).write_text(body + "\n", encoding="utf-8")
        print(f"Saved to {a.output} (secrets are saved in full)")
    if stopped:
        return 130
    return 1 if results and all("error" in r for r in results) else 0


if __name__ == "__main__":
    try:
        for stream in (sys.stdout, sys.stderr):  # old Windows consoles cannot print every character
            stream.reconfigure(errors="replace")
        code = main()
        sys.stdout.flush()
    except KeyboardInterrupt:
        code = 130
    except BrokenPipeError:  # e.g. piped into head
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        code = 0
    if code == 130:
        os._exit(130)  # do not wait for downloads still in progress
    sys.exit(code)

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import hunterx

# Split up so secret scanners do not flag this repository.
AWS = "AKIA" + "IOSFODNN7EXAMPLE"


def values(js, key):
    return [i["value"] for i in hunterx.analyse(js)[key]]


@pytest.mark.parametrize("js,expected", [
    ('fetch("/api/v1/users")', "/api/v1/users"),
    ("get('https://api.example.com/x?id=1')", "https://api.example.com/x?id=1"),
    ("fetch(`/users/${user.id}/orders`)", "/users/{var}/orders"),
    (r'"\/admin\/panel"', "/admin/panel"),
    ('"login.php?next=home"', "login.php?next=home"),
    ('"api/orders"', "api/orders"),
    ("fetch(`/x/${a ? 'b' : 'c'}/d`)", "/x/{var}/d"),
    ("""var r=/it's/;fetch("/after/stray/quote")""", "/after/stray/quote"),
])
def test_endpoints(js, expected):
    assert values(js, "endpoints") == [expected]


@pytest.mark.parametrize("js", ['"text/html"', '"/logo.png"', '"http://www.w3.org/2000/svg"', '"hello world"',
                                '"/"', '"MM/DD/YYYY"', '"//"', '"http://[bad"',
                                '"a"/},{begin:/"b"'])
def test_noise_ignored(js):
    assert values(js, "endpoints") == []


def test_params():
    js = 'f("/s?q=1&page=2"); new URLSearchParams(location.search).get("redirect"); url.searchParams.set("ref", x)'
    assert set(values(js, "params")) == {"q", "page", "redirect", "ref"}


@pytest.mark.parametrize("js,expected", [
    ('var p=new URLSearchParams(location.search);p.get("next")', ["next"]),
    ('const t=new URL(l).searchParams;t.getAll("ids")', ["ids"]),
    ('e=u.searchParams,n=1;e.set("ref",n)', ["ref"]),
    ('let $f=new FormData;$f.append("avatar",x)', ["avatar"]),
    ('var m=new Map;m.get("cacheKey")', []),
    ('var p=new URLSearchParams(q);xp.get("other");o.p.get("other")', []),
    ('var p=new URLSearchParams(q);' + ";" * 3000 + 'p.get("far")', []),
])
def test_params_in_minified_code(js, expected):
    assert values(js, "params") == expected


@pytest.mark.parametrize("url,kept", [
    ("https://twitter.com/", False), ("https://www.facebook.com", False), ("https://www.tiktok.com/@", False),
    ("https://json-schema.org/draft/2020-12/schema", False),
    ("https://twitter.com/acme", True), ("https://www.facebook.com/dialog/oauth/?client_id=1", True),
    ("https://notx.com/", True),
])
def test_generic_links(url, kept):
    assert values(f'"{url}"', "endpoints") == ([url] if kept else [])


def test_nested_template():
    assert values('`${b}/files/${id}${r?`?${r}`:""}`', "endpoints") == ["{var}/files/{var}"]


@pytest.mark.parametrize("given,expected", [
    ("target.com/app.js", "https://target.com/app.js"), ("//cdn.target.com/a.js", "https://cdn.target.com/a.js"),
    ("localhost:8000/a.js", "https://localhost:8000/a.js"), ("http://target.com/a.js", "http://target.com/a.js"),
])
def test_with_scheme(given, expected):
    assert hunterx.with_scheme(given) == expected


def test_secrets():
    found = hunterx.analyse(f'\n\nvar k="{AWS}"; var apiKey = "a8F3kq92LmZx01Pv"; password: "Enter password"')["secrets"]
    assert [(s["value"], s["line"]) for s in found] == [(AWS, 3), ("a8F3kq92LmZx01Pv", 3)]


def test_masking_and_escape_codes():
    r = [{"source": "a\x1b[31m", **hunterx.analyse(f'"{AWS}"')}]
    assert AWS not in hunterx.render(r, False) and AWS in hunterx.render(r, True)
    assert "\x1b" not in hunterx.render(r, True)


@pytest.fixture
def servers():
    seen, started = [], []

    def start(routes):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.server.server_port, self.path, self.headers.get("Cookie")))
                code, body, headers = routes.get(self.path, (404, "", {}))
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *a):
                pass
        s = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        started.append(s)
        return s.server_port
    yield start, seen
    for s in started:
        s.shutdown()


def test_page_scan_with_source_map(servers, tmp_path):
    start, _ = servers
    port = start({
        "/": (200, '<script src="/app.js"></script><script src="https://cdn.example/x.js"></script>'
                   '<script>fetch("/inline/route")</script>', {}),
        "/app.js": (200, 'fetch("/api/a")\n//# sourceMappingURL=app.js.map', {}),
        "/app.js.map": (200, json.dumps({"sources": ["src/a.ts"], "sourcesContent": ['fetch("/hidden/admin")']}), {}),
    })
    out = tmp_path / "r.json"
    assert hunterx.main(["-p", f"http://127.0.0.1:{port}/", "--source-maps", "--delay", "0", "-o", str(out)]) == 0
    text = out.read_text()
    assert all(x in text for x in ("/inline/route", "/api/a", "/hidden/admin"))


def test_cookie_not_sent_to_another_origin(servers):
    start, seen = servers
    other = start({"/b.js": (200, '"/api/b"', {})})
    first = start({"/a.js": (302, "", {"Location": f"http://127.0.0.1:{other}/b.js"})})
    assert hunterx.main(["-u", f"http://127.0.0.1:{first}/a.js", "-H", "Cookie: s=1", "--delay", "0"]) == 0
    assert (first, "/a.js", "s=1") in seen and (other, "/b.js", None) in seen


def test_errors_are_reported(servers, capsys):
    start, _ = servers
    assert hunterx.main(["-u", f"http://127.0.0.1:{start({})}/none.js"]) == 1
    assert "HTTP 404" in capsys.readouterr().out


def test_short_options_and_gzip(tmp_path, capsys):
    import gzip

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(gzip.compress(b'fetch("/api/zipped")'))

        def log_message(self, *a):
            pass
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{s.server_port}/a.js"
    (tmp_path / "l.txt").write_text(url)
    out = tmp_path / "o.txt"
    assert hunterx.main(["-file", str(tmp_path / "l.txt"), "-out", str(out)]) == 0
    assert "/api/zipped" in out.read_text()
    assert hunterx.main(["-url", url]) == 0
    s.shutdown()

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
    return [i["value"] for i in hunterx.extract(js)[key]]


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
    found = hunterx.extract(f'\n\nvar k="{AWS}"; var apiKey = "a8F3kq92LmZx01Pv"; password: "Enter password"')["secrets"]
    assert [(s["value"], s["line"]) for s in found] == [(AWS, 3), ("a8F3kq92LmZx01Pv", 3)]


def test_masking_and_escape_codes():
    r = [{"source": "a\x1b[31m", **hunterx.extract(f'"{AWS}"')}]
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


def test_cookie_stays_with_named_origins(servers):
    start, seen = servers
    cdn = start({"/cdn.js": (200, '"/api/c"', {})})
    page = start({"/": (200, f'<script src="http://localhost:{cdn}/cdn.js"></script><script src="/own.js"></script>', {}),
                  "/own.js": (200, "", {})})
    hunterx.main(["-p", f"http://127.0.0.1:{page}/", "--allow-host", "localhost", "-H", "Cookie: s=1"])
    assert (cdn, "/cdn.js", None) in seen and (page, "/own.js", "s=1") in seen


def test_cookie_not_sent_after_page_redirect(servers):
    start, seen = servers
    evil = start({"/": (200, '<script src="/e.js"></script>', {}), "/e.js": (200, "", {})})
    page = start({"/": (302, "", {"Location": f"http://localhost:{evil}/"})})
    hunterx.main(["-p", f"http://127.0.0.1:{page}/", "-H", "Cookie: s=1"])
    assert (evil, "/e.js", None) in seen and (evil, "/e.js", "s=1") not in seen


def test_https_upgrade_is_trusted():
    c = hunterx.Client({"Cookie": "s=1"}, 5, 0, False, ["http://target.com/a.js"])
    assert "Cookie" in c._headers("https://target.com/a.js")
    assert "Cookie" not in c._headers("https://target.com.evil.com/a.js")
    assert "Cookie" not in hunterx.Client({"Cookie": "s=1"}, 5, 0, False, ["https://t.com/"])._headers("http://t.com/")


def test_secret_inside_endpoint_is_masked():
    r = [{"source": "a", **hunterx.extract(f'"/cb?token={AWS}"')}]
    assert AWS not in hunterx.render(r, False) and AWS in hunterx.render(r, True)


def test_base_href_and_spaces(servers):
    start, seen = servers
    port = start({"/": (200, '<base href="/static/"><script src="my app.js"></script>', {})})
    hunterx.main(["-p", f"http://127.0.0.1:{port}/"])
    assert (port, "/static/my%20app.js", None) in seen


@pytest.mark.parametrize("js,expected", [
    ('axios.get("users/list")', ["users/list"]),
    ('x="\\u002Fapi\\u002Fx"', ["/api/x"]),
    ('t.get("text/html")', []),
    ('import x from "lodash/get"', []),
])
def test_relative_and_escaped_paths(js, expected):
    assert values(js, "endpoints") == expected


def test_bad_output_path_fails_before_scanning(servers):
    start, seen = servers
    port = start({})
    with pytest.raises(SystemExit):
        hunterx.main(["-url", f"http://127.0.0.1:{port}/a.js", "-out", "/no/such/dir/o.txt"])
    assert seen == []


@pytest.mark.skipif(sys.platform == "win32", reason="SIGINT")
def test_ctrl_c_stops_quickly_and_saves(tmp_path):
    import signal
    import socket
    import subprocess
    import time
    hang = socket.create_server(("127.0.0.1", 0))  # accepts, never answers
    (tmp_path / "l.txt").write_text(f"http://127.0.0.1:{hang.getsockname()[1]}/a.js")
    (tmp_path / "a.js").write_text('fetch("/api/kept")')
    out = tmp_path / "o.txt"
    p = subprocess.Popen([sys.executable, hunterx.__file__, "-f", str(tmp_path / "a.js"), "-l", str(tmp_path / "l.txt"),
                          "-o", str(out)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    p.send_signal(signal.SIGINT)
    assert p.wait(3) == 130
    assert "/api/kept" in out.read_text()


# Output of real minifiers (esbuild, terser, babel)
@pytest.mark.parametrize("js,endpoints", [
    ('fetch("/files/"+e+"/download")', ["/files/{var}/download"]),
    ('fetch("/a/"+e+"/b/"+t.id+"/c?tab="+n)', ["/a/{var}/b/{var}/c?tab={var}"]),
    ('fetch("/x/"+encodeURIComponent(e)+"/y")', ["/x/{var}/y"]),
    ('fetch("/coupons/"+(a?t:e)+"/apply")', ["/coupons/{var}/apply"]),
    ('fetch("/users/".concat(e,"/orders"))', ["/users/{var}/orders"]),
    ('fetch("".concat(t.base,"/members/").concat(e))', ["{var}/members/{var}"]),
    ('fetch("https://".concat(e,".site.io/status"))', ["https://{var}.site.io/status"]),
    ('h.delete("carts/".concat(e))', ["carts/{var}"]),
    ('x.open("POST","ajax/save")', ["ajax/save"]),
    (r'n="{\"url\":\"/private/api\"}"', ["/private/api"]),
    ('"auth/user-not-found";"auth/network-request-failed";"/v1/token"', ["/v1/token"]),
    ('["and/or","MM/DD/YYYY","image/png","24/7","N/A","Africa/Cairo"]', []),
])
def test_built_code(js, endpoints):
    assert values(js, "endpoints") == endpoints


@pytest.mark.parametrize("js,params", [
    ('axios.post("/o",{amount:e,"notify.email":t,deep:{no:1}})', ["amount", "notify.email", "deep"]),
    ('h.patch("/m/".concat(encodeURIComponent(e),"/s"),{theme:t})', ["theme"]),
    ('fetch("/l",{method:"POST",body:JSON.stringify({user:e,pass:t})})', ["user", "pass"]),
    ('const p={orderId:e};axios.put("/o",p)', ["orderId"]),
    ('$.ajax({url:"/c",data:{itemId:e}})', ["itemId"]),
    ('new Vue({data:{visible:!0}})', []),
    ('$.get("/p",{page:1})', ["page"]),
    ('axios.get("/p",{headers:{a:1},params:{q:e}})', ["q"]),
    ('ky.post("a/b",{json:{code:e}})', ["code"]),
    ('new URLSearchParams({grant_type:"x"})', ["grant_type"]),
    ('(n=new FormData).append("scan",o)', ["scan"]),
    ('u+"?rt="+e+"&x="+t', ["rt", "x"]),
    ('t.path("docId",e.docId,{}),t.query("page",e.page,{})', ["docId", "page"]),
    ('$(e).query("div.item")', []),
    ('typeof{}?module.exports=e:0', []),
])
def test_built_params(js, params):
    assert sorted(values(js, "params")) == sorted(params)


@pytest.mark.parametrize("js,found", [
    ('{password:"Adm1n@2024"}', ["Adm1n@2024"]),
    ('{refreshToken:"9b1deb4d3b7d4bad9bdd2b0d7b3dcb6d"}', ["9b1deb4d3b7d4bad9bdd2b0d7b3dcb6d"]),
    ('"Basic YWRtaW46c2VjcmV0MTIz"', ["Basic YWRtaW46c2VjcmV0MTIz"]),
    ('"Basic Authentication required"', []),
    ('{type:"password",password:"Enter password",token:"token_missing"}', []),
])
def test_secret_rules(js, found):
    assert values(js, "secrets") == found


def test_hostile_input_is_fast():
    import time
    start = time.monotonic()
    for js in ('"/a"' + "+b" * 50000, "data:{" * 30000, "=JSON.stringify({" * 15000, "params:{a:" * 15000,
               '"".concat(' * 20000, "`/a${" * 30000, ".post(a," * 20000, "\\" * 50000):
        hunterx.extract(js)
    assert time.monotonic() - start < 15


@pytest.mark.parametrize("raw", ["http://127.0.0.1:9/a.js\n".encode("utf-16"), b"\xef\xbb\xbfhttp://127.0.0.1:9/a.js\r\n# x\r\n"])
def test_list_encodings(raw, tmp_path):
    f = tmp_path / "l.txt"
    f.write_bytes(raw)
    assert hunterx.read_list(str(f)) == ["http://127.0.0.1:9/a.js"]


@pytest.mark.parametrize("args", [["-url", "http://[bad"], ["-p", "http://[bad"], ["-url", ""], ["-url", "ftp://x/y"],
                                  ["-url", "http://h:99999999/a"], ["-f", "missing.js"]])
def test_bad_input_is_an_error_not_a_crash(args, capsys):
    assert hunterx.main(args) == 1
    assert "[!]" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["-H", "A: b\nC: d"], ["-H", "no colon"], ["--timeout", "-1"], ["-file", "missing.txt"]])
def test_bad_options_are_explained(args):
    with pytest.raises(SystemExit) as e:
        hunterx.main(["-url", "http://127.0.0.1:9/a.js", *args])
    assert e.value.code == 2


def test_binary_list_is_refused(tmp_path):
    f = tmp_path / "l.txt"
    f.write_bytes(bytes(range(256)))
    with pytest.raises(SystemExit):
        hunterx.main(["-file", str(f)])


def test_odd_servers(servers, capsys):
    start, _ = servers
    port = start({
        "/charset.js": (200, '"/api/charset"', {"Content-Type": "text/javascript; charset=nope"}),
        "/br.js": (200, "xx", {"Content-Encoding": "br"}),
        "/loop.js": (302, "", {"Location": "/loop.js"}),
        "/busy.js": (503, "", {"Retry-After": "0"}),
    })
    urls = [x for n in ("charset", "br", "loop", "busy") for x in ("-url", f"http://127.0.0.1:{port}/{n}.js")]
    assert hunterx.main(urls) == 0
    out = capsys.readouterr().out
    assert all(x in out for x in ("/api/charset", "unsupported compression", "too many redirects", "HTTP 503"))


def test_retry_after_busy(servers):
    start, seen = servers
    port = start({"/a.js": (503, "", {"Retry-After": "0"})})
    client = hunterx.Client({}, 5, 0, False, [])
    with pytest.raises(hunterx.HTTPError):
        client.get(f"http://127.0.0.1:{port}/a.js")
    assert len(seen) == 3


def test_inline_source_map():
    import base64

    class Fake:
        def get(self, url):
            data = json.dumps({"sources": ["a.ts", None], "sourcesContent": ['fetch("/hidden")', None]})
            return url, "1\n//# sourceMappingURL=data:application/json;base64," + base64.b64encode(data.encode()).decode()
    assert "/hidden" in str(hunterx.scan_url(Fake(), "http://t/a.js", True))


def test_console_that_cannot_print_every_character(tmp_path):
    import os
    import subprocess
    (tmp_path / "a.js").write_text('fetch("https://실례.com/z")', encoding="utf-8")
    r = subprocess.run([sys.executable, hunterx.__file__, "-f", str(tmp_path / "a.js")], capture_output=True,
                       env={**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"})
    assert r.returncode == 0 and b"endpoints: 1" in r.stdout


def requests(js):
    return [(e["method"], e["path"], e["params"]) for e in hunterx.analyse_deep(js)["api"]]


@pytest.mark.parametrize("js,expected", [
    ('axios.post("/o",{amount:e})', [("POST", "/o", ["amount"])]),
    ('h.delete("/m/"+e)', [("DELETE", "/m/{var}", [])]),
    ('axios.get("/s?a=1",{params:{q:e}})', [("GET", "/s?a=1", ["a", "q"])]),
    ('fetch("/l",{method:"PUT",body:JSON.stringify({user:e})})', [("PUT", "/l", ["user"])]),
    ('fetch(`/u/${e}`)', [("GET", "/u/{var}", [])]),
    ('$.ajax({type:"POST",url:"/c",data:{itemId:e}})', [("POST", "/c", ["itemId"])]),
    ('x.open("DELETE","/z/"+e)', [("DELETE", "/z/{var}", [])]),
    ('this.http.get(t.c.apiUrl+`/user/${e}/restore`)', [("GET", "/user/{var}/restore", [])]),
    ('$.ajax({url:base+"/c/"+e,method:"PUT"})', [("PUT", "/c/{var}", [])]),
    ('m.get("text/html");cache.get("key")', []),
    ('function f(e,t){const n=new R(t,f.PATH,"put");return n&&(n.path("id",e.id,{}),n.query("full",e.full,{}),n.body(e.body,"a/b")),'
     'e.request(n.build())}f.PATH="/api/x/{id}";', [("PUT", "/api/x/{id}", ["full", "(body)"])]),
])
def test_requests(js, expected):
    assert requests(js) == expected


@pytest.mark.parametrize("js,kinds", [
    ('e.innerHTML=t', ["HTML written from a variable"]),
    ('e.innerHTML="<b>x</b>";', []),
    ('e.innerHTML==t', []),
    ('window.addEventListener("message",e=>{run(e.data)})', ["Message listener (no origin check seen nearby)"]),
    ('window.addEventListener("message",e=>{if(e.origin!==o)return})', ["Message listener"]),
    ('p.postMessage(d,"*")', ["postMessage to any site"]),
    ('location.href=e', ["Page address set from a variable"]),
    ('location.href="/home"', []),
    ('this.location=e;n.location=e', []),
    ('window.location=e', ["Page address set from a variable"]),
    ('t.bypassSecurityTrustHtml(e)', ["Angular sanitizer bypass"]),
    ('eval(e);medieval(e);x.eval(e)', ["Code run from a string"]),
])
def test_review_notes(js, kinds):
    assert [n["type"] for n in hunterx.analyse_deep(js)["review"]] == kinds


def test_analyze_output(tmp_path, capsys):
    secret = "a8F3kq92LmZx01Pv"
    (tmp_path / "main.js").write_text(
        f'n.e(417);axios.put("/u/1",{{role:e}});x={{apiKey:"{secret}"}};d.innerHTML=t+"{secret}";r="ROLE_SYSTEM_ADMIN_WRITE";'
        'sessionStorage.setItem("access_token",e)')
    assert hunterx.main(["-f", str(tmp_path / "main.js"), "--analyze"]) == 0
    out = capsys.readouterr().out
    assert all(x in out for x in ("PUT     /u/1   [role]", "ROLE_SYSTEM_ADMIN_WRITE", "sessionStorage: access_token", "runtime*.js"))
    assert secret not in out
    (tmp_path / "runtime.js").write_text('r.u=e=>(76===e?"common":e)+"."+{76:"aa11",417:"bb22"}[e]+".js"')
    (tmp_path / "common.aa11.js").write_text("1")
    hunterx.main(["-f", str(tmp_path), "--analyze"])
    out = capsys.readouterr().out.partition("not scanned yet (1)")[2]
    assert "417.bb22.js" in out and "common" not in out


def test_analyze_hostile_input_is_fast():
    import time
    start = time.monotonic()
    for js in ('fetch("/a",{' * 20000, '.post("/a",{' * 20000, 'url:"/a",data:{' * 20000, 'a.PATH,"get")' * 20000,
               '{1:"a",' * 20000, "a.innerHTML=" * 20000, "a" * 250000, "eval(" * 30000, ".postMessage(" * 20000, '"a":"b",' * 30000):
        hunterx.analyse_deep(js)
    assert time.monotonic() - start < 20


RUNTIME = 'r.u=e=>(7===e?"common":e)+"."+{7:"aaaa1111",8:"bbbb2222",9:"cccc3333"}[e]+".js"'


def test_analyze_follows_files_loaded_later(servers, capsys):
    start, seen = servers
    port = start({
        "/app/": (200, '<script src="runtime.js"></script><script src="main.js"></script>', {}),
        "/app/runtime.js": (200, RUNTIME, {}),
        "/app/main.js": (200, 'import("./lazy/x.js");import("https://other.example/y.js")', {}),
        "/app/common.aaaa1111.js": (200, 'f=new FormData,f.append("userId",e),f.append("token",t),h.post(b+"/password/apply",f)', {}),
        "/app/8.bbbb2222.js": (200, 'h.get(`/api/invoice/${e}`)', {}),
        "/app/9.cccc3333.js": (200, "<!doctype html><title>app</title>", {}),
        "/app/lazy/x.js": (200, 'h.put("/api/user/"+e,{role:t});import("./deep.js")', {}),
        "/app/lazy/deep.js": (200, 'h.post("/api/import",{url:e})', {}),
    })
    url = f"http://127.0.0.1:{port}/app/"
    assert hunterx.main(["-p", url, "--analyze"]) == 0
    out = capsys.readouterr().out
    assert "[userId, token]  <-- token and user id sent together" in out
    assert all(x in out for x in ("Password reset", "Changing users", "(SSRF) (1)", "File upload", "(IDOR) (1)"))
    assert "this is an HTML page" in out and "not scanned yet" not in out
    assert len(seen) == len(set(seen)) == 8
    seen.clear()
    hunterx.main(["-p", url, "--analyze", "--no-follow"])
    assert len(seen) == 3 and "not scanned yet (3)" in capsys.readouterr().out


@pytest.mark.parametrize("source,runtime,expected", [
    ("https://t.io/", 'r.u=e=>"static/js/"+e+"."+{1:"aa"}[e]+".chunk.js"', "https://t.io/static/js/1.aa.chunk.js"),
    ("https://t.io/static/js/main.js", 'r.u=e=>"static/js/"+e+"."+{1:"aa"}[e]+".chunk.js"', "https://t.io/static/js/1.aa.chunk.js"),
    ("https://t.io/a/runtime.js", 'r.u=e=>e+"."+{1:"aa"}[e]+".js"', "https://t.io/a/1.aa.js"),
    ("https://t.io/a (inline script 1)", 'r.u=e=>e+"."+{1:"aa"}[e]+".js"', "https://t.io/1.aa.js"),
])
def test_later_file_addresses(source, runtime, expected):
    assert hunterx.later_files({"source": source, "analysis": hunterx.analyse_deep(runtime)}) == [expected]


def test_library_code_is_set_aside():
    notes = hunterx.analyse_deep('M.innerHTML=C+n.htmlPrefilter(u);' + ";" * 2000 + "box.innerHTML=t")["review"]
    assert [n["library"] for n in notes] == [True, False]

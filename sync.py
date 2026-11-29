import urllib.parse
import re
import base64, json, re, socket, ssl, subprocess, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, parse_qs, quote

TITLE = "Бахмут VPN UA"

def _node_rank(link: str) -> int:
    low = link.lower()
    if "type=xhttp" in low:
        return 60
    if "type=ws" in low and "security=tls" in low and ":443?" in low:
        return 5
    if "type=ws" in low and "security=tls" in low and ":2083?" in low:
        return 10
    if "security=reality" in low:
        return 15
    if "type=ws" in low and "security=tls" in low and ":8443?" in low:
        return 35
    return 25


import socket, time
from urllib.parse import urlparse

def _measure_rtt(link: str) -> float:
    try:
        p = urlparse(link)
        host, port = p.hostname, p.port or 443
        if not host:
            return 9999.0
        t0 = time.monotonic()
        with socket.create_connection((host, port), timeout=2.2):
            return (time.monotonic() - t0) * 1000.0
    except Exception:
        return 9999.0

def _filter_alive_fast(links, max_rtt_ms=1200.0):
    alive = []
    for u in links:
        rtt = _measure_rtt(u)
        if rtt < 9999.0:
            alive.append((rtt, u))
    alive.sort(key=lambda pair: pair[0])
    return [u for _, u in alive]

MAX_NODES = 28
SUB_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"
CACHE_FILE = "sub_cache.json"
EXTRA_URLS = []

def valid(u):
    p = urlparse(u.split("#", 1)[0])
    h = (p.hostname or "").lower()
    return bool(p.username and h and p.port and p.port > 1 and h not in {"0.0.0.0","127.0.0.1","localhost"})

def pick_transport_params(stream):
    params = {}
    if not isinstance(stream, dict):
        return params
    net = (stream.get("network") or "tcp").lower()
    for k in ("wsSettings", "xhttpSettings", "splithttpSettings", "grpcSettings", "httpSettings", "tcpSettings", "kcpSettings"):
        sub = stream.get(k)
        if isinstance(sub, dict):
            for fk in ("path", "serviceName", "mode"):
                if sub.get(fk):
                    params[fk] = str(sub[fk])
            hdr = sub.get("headers")
            if isinstance(hdr, dict):
                for hk, hv in hdr.items():
                    if hk.lower() == "host" and hv:
                        params["host"] = str(hv)
            if sub.get("host"):
                params["host"] = str(sub["host"])
    if net == "grpc" and "serviceName" in params and "path" not in params:
        params["path"] = params["serviceName"]
    return params

def build_vless_uri(uid, addr, port, tag="BoltSub", net="tcp", sec="none", flow="", sni="", fp="", pbk="", sid="", spx="", alpn="", extra=None):
    qs = ["encryption=none", f"type={net}", f"security={sec}"]
    if flow:
        qs.append(f"flow={quote(str(flow))}")
    if sni:
        qs.append(f"sni={quote(str(sni))}")
    if fp:
        qs.append(f"fp={quote(str(fp))}")
    if pbk:
        qs.append(f"pbk={quote(str(pbk))}")
    if sid:
        qs.append(f"sid={quote(str(sid))}")
    if spx:
        qs.append(f"spx={quote(str(spx))}")
    if alpn:
        if isinstance(alpn, list):
            alpn = ",".join(str(x) for x in alpn if x)
        if alpn:
            qs.append(f"alpn={quote(str(alpn))}")
    if isinstance(extra, dict):
        for ek in ("host", "path", "mode", "serviceName"):
            if extra.get(ek):
                qs.append(f"{ek}={quote(str(extra[ek]))}")
    return f"vless://{uid}@{addr}:{port}?{'&'.join(qs)}#{quote(str(tag))}"

def parse_vless_from_json_obj(obj, out):
    if isinstance(obj, dict):
        proto = str(obj.get("protocol") or obj.get("type") or "").lower()
        tag_val = str(obj.get("tag") or obj.get("ps") or "").lower()
        if proto == "vless":
            st = obj.get("settings") or {}
            stream = obj.get("streamSettings") or obj.get("tls") or {}
            net = stream.get("network") or obj.get("transport") or "tcp"
            if isinstance(net, dict):
                net = net.get("type") or "tcp"
            net = str(net or "tcp").lower()
            sec = str(stream.get("security") or ("reality" if isinstance(stream.get("realitySettings"), dict) else ("tls" if isinstance(stream.get("tlsSettings"), dict) else "none"))).lower()
            rs = stream.get("realitySettings") or obj.get("reality") or {}
            ts = stream.get("tlsSettings") or {}
            sni = rs.get("serverName") or ts.get("serverName") or obj.get("server_name") or obj.get("sni") or ""
            fp = rs.get("fingerprint") or ts.get("fingerprint") or obj.get("fingerprint") or ""
            pbk = rs.get("publicKey") or obj.get("public_key") or ""
            sid = rs.get("shortId") or obj.get("short_id") or ""
            spx = rs.get("spiderX") or ""
            alpn = ts.get("alpn") or stream.get("alpn") or obj.get("alpn") or ""
            tr = pick_transport_params(stream)
            tag = obj.get("tag") or obj.get("ps") or "BoltSub"

            vnext_list = st.get("vnext") or []
            if vnext_list:
                for v in vnext_list:
                    addr = v.get("address")
                    port = v.get("port")
                    for usr in (v.get("users") or []):
                        uid = usr.get("id") or usr.get("uuid")
                        flow = usr.get("flow") or ""
                        if uid and addr and port:
                            out.append(build_vless_uri(uid, addr, port, tag, net, sec, flow, sni, fp, pbk, sid, spx, alpn, tr))
            else:
                addr = obj.get("address") or obj.get("server")
                port = obj.get("port") or obj.get("server_port")
                uid = obj.get("id") or obj.get("uuid")
                flow = obj.get("flow") or ""
                if uid and addr and port:
                    out.append(build_vless_uri(uid, addr, port, tag, net, sec, flow, sni, fp, pbk, sid, spx, alpn, tr))

        for val in obj.values():
            parse_vless_from_json_obj(val, out)
    elif isinstance(obj, list):
        for item in obj:
            parse_vless_from_json_obj(item, out)

def extract_links(raw_text):
    found = []
    txt = (raw_text or "").strip()
    if not txt:
        return found
    if "vless://" not in txt and not txt.lstrip().startswith(("{", "[")):
        try:
            padded = txt + "=" * ((4 - len(txt) % 4) % 4)
            dec = base64.b64decode(padded).decode("utf-8", "ignore")
            if dec.strip():
                txt = dec
        except Exception:
            pass
    found.extend(re.findall(r"(?:vless|hysteria2)://[^\s\"'<>\\]+", txt))
    s_strip = txt.lstrip()
    if s_strip.startswith(("{", "[")):
        try:
            data = json.loads(s_strip)
            parse_vless_from_json_obj(data, found)
        except Exception:
            pass
    return [x for x in found if valid(x)]

sub_links = []
for h in [
    # {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "android-test", "x-device-os": "android", "x-ver": "3.9.7"},
]:
    try:
        req = urllib.request.Request(SUB_URL, headers=h)
        raw = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
        for u in extract_links(raw):
            if u not in sub_links:
                sub_links.append(u)
    except Exception as e:
        print(f"[SUB ERR] {e}")

print(f"[SUB TOTAL] {len(sub_links)} unique links")

extra_links = []
for url in EXTRA_URLS:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.8.23"})
        raw = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
        found = extract_links(raw)
        print(f"[INFO] {len(found)} valid from {url}")
        extra_links.extend(found)
    except Exception as e:
        print(f"[ERR] {url}: {e}")

def score_u(u):
    q = parse_qs(urlparse(u.split("#", 1)[0]).query)
    t = (q.get("type") or ["tcp"])[0].lower()
    s = (q.get("security") or ["none"])[0].lower()
    sc = 0
    if (t, s) in {("tcp", "reality"), ("ws", "tls"), ("xhttp", "reality")}:
        sc += 5
    if s in {"reality", "tls"}:
        sc += 2
    if q.get("sni"):
        sc += 1
    return sc

def probe(u):
    try:
        t0 = time.monotonic()
        p = urlparse(u.split("#", 1)[0])
        sni = (parse_qs(p.query).get("sni") or [p.hostname])[0]
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((p.hostname, p.port), timeout=1.3) as sock:
            sock.settimeout(1.3)
            if p.port in (443, 8443, 2053, 2083, 2087, 2096) or "sni=" in p.query:
                with ctx.wrap_socket(sock, server_hostname=sni or p.hostname) as ss:
                    ss.sendall(f"HEAD / HTTP/1.1\r\nHost: {sni or p.hostname}\r\nConnection: close\r\n\r\n".encode())
                    if not ss.recv(128):
                        return None
            return (time.monotonic() - t0 - score_u(u) * 0.08, u)
    except Exception:
        return None

with ThreadPoolExecutor(max_workers=40) as ex:
    sub_probed = [res for res in ex.map(probe, sub_links) if res]
sub_probed.sort(key=lambda x: x[0])
sub_alive = [u for _, u in sub_probed]
sub_rest = [u for u in sub_links if u not in sub_alive]

extra_ranked = sorted(extra_links, key=score_u, reverse=True)[:400]
with ThreadPoolExecutor(max_workers=40) as ex:
    extra_probed = [res for res in ex.map(probe, extra_ranked) if res]
extra_probed.sort(key=lambda x: x[0])
extra_alive = [u for _, u in extra_probed]

sel = []
used = set()
for u in (sub_alive + sub_rest + extra_alive):
    if "0.0.0.0:1" in u or "App%20not%20supported" in u or "App not supported" in u:
        continue
    p = urlparse(u.split("#", 1)[0])
    k = f"{p.username}@{p.hostname}:{p.port}:{parse_qs(p.query).get('type',[''])[0]}"
    _tag = urllib.parse.unquote(u.split("#", 1)[1]).strip() if "#" in u else ""
    _tkey = f"tag:{_tag}" if _tag else k
    if k not in used and _tkey not in used:
        used.add(k)
        if _tag:
            used.add(_tkey)
        sel.append(u)
    if len(sel) >= MAX_NODES:
        break

_prot = []
try:
    with open("protected_nodes.txt", "r", encoding="utf-8") as _pf:
        _prot = [l.strip() for l in _pf if l.strip() and not l.strip().startswith("#")]
except FileNotFoundError:
    _prot = []
_prot_keys = set()
_clean_prot = []
for _pu in _prot:
    _pp = urlparse(_pu.split("#", 1)[0])
    _pk = f"{_pp.username}@{_pp.hostname}:{_pp.port}:{parse_qs(_pp.query).get('type', [''])[0]}"
    if _pk not in _prot_keys:
        _prot_keys.add(_pk)
        _clean_prot.append(_pu)
_alive_sel = _filter_alive_fast(sel)
_candidates = _alive_sel if _alive_sel else sel
_rest_filtered = []
for _ru in _candidates:
    _rp = urlparse(_ru.split("#", 1)[0])
    _rk = f"{_rp.username}@{_rp.hostname}:{_rp.port}:{parse_qs(_rp.query).get('type', [''])[0]}"
    if _rk not in _prot_keys:
        _rest_filtered.append(_ru)
out = (_clean_prot + _rest_filtered)[:MAX_NODES]
b64 = base64.b64encode(TITLE.encode()).decode("ascii")
open("sub.txt", "w", encoding="utf-8").write("\n".join([f"#profile-title: base64:{b64}", "#profile-update-interval: 1"] + out) + "\n")
subprocess.run(["git", "add", "sub.txt"], check=True)
if subprocess.run(["git", "diff", "--staged", "--quiet"]).returncode != 0:
    subprocess.run(["git", "commit", "-m", "Tune 16-node list to reach 8+ working nodes"], check=True)
subprocess.run(["git", "fetch", "origin"], check=False)
if subprocess.run(["git", "push", "-u", "origin", "main"]).returncode != 0:
    subprocess.run(["git", "push", "--force-with-lease", "origin", "main"], check=True)
print(f"Pushed {len(out)} nodes! (sub alive: {len(sub_alive)}, extra alive: {len(extra_alive)})")

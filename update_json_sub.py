import base64
import copy
import json
import urllib.request
from urllib.parse import urlparse, parse_qs, unquote

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"

headers_list = [
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "v2rayNG/1.8.23"},
]

def parse_vless_entries(text):
    entries = []
    seen = set()
    for line in text.splitlines():
        u = line.strip()
        if not u.startswith("vless://") or u in seen:
            continue
        seen.add(u)
        if "0.0.0.0:1" in u or "App%20not%20supported" in u or "App not supported" in u:
            continue
        body, _, frag = u.partition("#")
        p = urlparse(body)
        if not p.hostname or not p.port or not p.username:
            continue
        qs = parse_qs(p.query)
        raw_name = unquote(frag).strip() if frag else f"{p.hostname}:{p.port}"
        entries.append({
            "name": raw_name,
            "address": p.hostname,
            "port": int(p.port),
            "id": p.username,
            "encryption": qs.get("encryption", ["none"])[0],
            "flow": qs.get("flow", [""])[0],
            "type": qs.get("type", ["tcp"])[0],
            "security": qs.get("security", ["none"])[0],
            "sni": qs.get("sni", [""])[0],
            "fp": qs.get("fp", ["chrome"])[0],
            "pbk": qs.get("pbk", [""])[0],
            "sid": qs.get("sid", [""])[0],
            "spx": qs.get("spx", ["/"])[0],
            "path": qs.get("path", ["/"])[0],
            "host": qs.get("host", [""])[0],
            "mode": qs.get("mode", ["auto"])[0],
            "alpn": qs.get("alpn", [""])[0],
            "extra": qs.get("extra", [""])[0],
        })
    return entries

fresh_entries = []
for hdr in headers_list:
    try:
        req = urllib.request.Request(SRC_URL, headers=hdr)
        raw = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="ignore").strip()
        cands = [raw]
        cur = raw
        for _ in range(2):
            if "vless://" in cur:
                break
            try:
                cur = base64.b64decode(cur + "=" * (-len(cur) % 4)).decode("utf-8", errors="ignore").strip()
                cands.append(cur)
            except Exception:
                break
        for c in cands:
            parsed = parse_vless_entries(c)
            if parsed:
                fresh_entries = parsed
                break
        if fresh_entries:
            print(f"Fetched {len(fresh_entries)} fresh nodes using {hdr.get('User-Agent')}")
            break
    except Exception as e:
        print("Fetch error:", e)

if not fresh_entries:
    raise SystemExit("No fresh nodes fetched")

with open("sub.txt", encoding="utf-8") as f:
    old_data = json.load(f)

protected_profiles = old_data[:2]
protected_endpoints = set()
for p in protected_profiles:
    for ob in p.get("outbounds", []):
        if isinstance(ob, dict) and ob.get("protocol") == "vless":
            for vn in ob.get("settings", {}).get("vnext", []):
                protected_endpoints.add((vn.get("address"), int(vn.get("port", 0))))

template = copy.deepcopy(old_data[2] if len(old_data) > 2 else old_data[1])
built_profiles = list(protected_profiles)

for entry in fresh_entries:
    if (entry["address"], entry["port"]) in protected_endpoints:
        continue

    prof = copy.deepcopy(template)
    prof["remarks"] = entry["name"]

    user_obj = {
        "id": entry["id"],
        "encryption": entry["encryption"],
    }
    if entry["flow"]:
        user_obj["flow"] = entry["flow"]

    ss = {"network": entry["type"]}
    if entry["type"] == "tcp":
        ss["tcpSettings"] = {}
    elif entry["type"] == "xhttp":
        xhttp = {"mode": entry["mode"], "path": entry["path"]}
        if entry["host"]:
            xhttp["host"] = entry["host"]
        if entry["extra"]:
            try:
                xhttp["extra"] = json.loads(entry["extra"])
            except Exception:
                pass
        ss["xhttpSettings"] = xhttp
    elif entry["type"] == "ws":
        ws = {"path": entry["path"]}
        if entry["host"]:
            ws["headers"] = {"Host": entry["host"]}
        ss["wsSettings"] = ws
    elif entry["type"] == "grpc":
        ss["grpcSettings"] = {"serviceName": entry["path"].lstrip("/")}

    if entry["security"] == "reality":
        ss["security"] = "reality"
        ss["realitySettings"] = {
            "serverName": entry["sni"],
            "fingerprint": entry["fp"],
            "publicKey": entry["pbk"],
            "shortId": entry["sid"],
            "spiderX": entry["spx"],
        }
    elif entry["security"] == "tls":
        ss["security"] = "tls"
        tls_set = {"serverName": entry["sni"], "fingerprint": entry["fp"]}
        if entry["alpn"]:
            tls_set["alpn"] = [a.strip() for a in entry["alpn"].split(",") if a.strip()]
        ss["tlsSettings"] = tls_set
    else:
        ss["security"] = "none"

    proxy_outbound = {
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": entry["address"],
                    "port": entry["port"],
                    "users": [user_obj],
                }
            ]
        },
        "streamSettings": ss,
    }

    new_outbounds = [proxy_outbound]
    for ob in prof.get("outbounds", []):
        if isinstance(ob, dict) and ob.get("protocol") != "vless":
            new_outbounds.append(ob)

    prof["outbounds"] = new_outbounds
    built_profiles.append(prof)

with open("sub.txt", "w", encoding="utf-8") as f:
    json.dump(built_profiles, f, ensure_ascii=False, indent=2)

print("Profiles in sub.txt:")
for i, p in enumerate(built_profiles):
    print(f"  [{i}] {p.get('remarks')}")

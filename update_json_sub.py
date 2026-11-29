import base64
import json
import urllib.request
from urllib.parse import urlparse, parse_qs

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"

headers_list = [
    {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "v2rayNG/1.8.23"},
]

def parse_vless_list(text):
    nodes = []
    for line in text.splitlines():
        u = line.strip()
        if not u.startswith("vless://"):
            continue
        if "0.0.0.0:1" in u or "App%20not%20supported" in u or "App not supported" in u:
            continue
        body, _, _ = u.partition("#")
        p = urlparse(body)
        if not p.hostname or not p.port or not p.username:
            continue
        qs = parse_qs(p.query)
        nodes.append({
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
            "path": qs.get("path", ["/"])[0],
            "mode": qs.get("mode", ["auto"])[0],
        })
    return nodes

fresh_nodes = []
for hdr in headers_list:
    try:
        req = urllib.request.Request(SRC_URL, headers=hdr)
        raw = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="ignore").strip()
        # Пробуем как есть или декодировать base64 (иногда в 2 прохода)
        candidates = [raw]
        cur = raw
        for _ in range(2):
            try:
                pad = "=" * (-len(cur) % 4)
                cur = base64.b64decode(cur + pad).decode("utf-8", errors="ignore").strip()
                candidates.append(cur)
            except Exception:
                break
        for cand in candidates:
            parsed = parse_vless_list(cand)
            if parsed:
                fresh_nodes = parsed
                break
        if fresh_nodes:
            print(f"Got {len(fresh_nodes)} nodes using {hdr.get('User-Agent')}")
            break
    except Exception as e:
        print("Attempt error:", e)

if not fresh_nodes:
    raise SystemExit("Still no fresh vless nodes found")

with open("sub.txt", encoding="utf-8") as f:
    data = json.load(f)

prot_count = 2  # первые 2 профиля — твои отдельные обходы из protected_nodes.txt
idx = 0
updated_profiles = 0

for prof in data[prot_count:]:
    changed = False
    for ob in prof.get("outbounds", []):
        if isinstance(ob, dict) and ob.get("protocol") == "vless" and ob.get("tag") != "proxy":
            node = fresh_nodes[idx % len(fresh_nodes)]
            idx += 1
            vnext = ob.get("settings", {}).get("vnext", [])
            if vnext:
                vnext[0]["address"] = node["address"]
                vnext[0]["port"] = node["port"]
                users = vnext[0].get("users", [])
                if users:
                    users[0]["id"] = node["id"]
                    users[0]["encryption"] = node["encryption"]
                    users[0]["flow"] = node["flow"]
            ss = ob.setdefault("streamSettings", {})
            ss["network"] = node["type"]
            if node["type"] == "xhttp":
                ss["xhttpSettings"] = {"mode": node["mode"], "host": "", "path": node["path"]}
            elif node["type"] == "ws":
                ss["wsSettings"] = {"path": node["path"], "headers": {}}
            if node["security"] == "reality":
                ss["security"] = "reality"
                ss["realitySettings"] = {
                    "serverName": node["sni"],
                    "fingerprint": node["fp"],
                    "publicKey": node["pbk"],
                    "shortId": node["sid"],
                    "spiderX": "/",
                }
            changed = True
    if changed:
        updated_profiles += 1

with open("sub.txt", "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)

print(f"Updated {updated_profiles} JSON profiles. First 2 standalone bypass profiles kept intact.")

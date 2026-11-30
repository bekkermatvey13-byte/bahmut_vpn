import base64
import os
import subprocess
import urllib.parse
import urllib.request

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"
EXTRA_FILE = "extra_bypass.txt"

HEADERS_LIST = [
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "v2rayNG/1.8.23"},
]

def decode_sub(text: str) -> str:
    cur = text.strip()
    if not cur:
        return ""
    for _ in range(2):
        if any(k in cur for k in ("vless://", "vmess://", "trojan://", "ss://", '"outbounds"')):
            break
        try:
            padded = cur + "=" * (-len(cur) % 4)
            dec = base64.b64decode(padded).decode("utf-8", errors="ignore").strip()
            if dec and any(k in dec for k in ("vless://", "vmess://", "trojan://", "ss://", "://", "{", "[")):
                cur = dec
            else:
                break
        except Exception:
            break
    return cur.strip()

def tune_vless_xhttp(uri: str, idx: int) -> str:
    if not uri.startswith("vless://") or "type=xhttp" not in uri:
        return uri
    base_and_frag = uri.split("#", 1)[0]
    if "?" not in base_and_frag:
        return f"{base_and_frag}#%E2%9A%A1%20XHTTP%20LTE%20%23{idx}"
    head, qs = base_and_frag.split("?", 1)
    params = urllib.parse.parse_qs(qs, keep_blank_values=True)
    if not params.get("path", [""])[0]:
        params["path"] = ["%2F"]
    if not params.get("mode", [""])[0]:
        params["mode"] = ["auto"]
    if not params.get("fp", [""])[0]:
        params["fp"] = ["chrome"]
    new_qs = "&".join(f"{k}={v[0]}" for k, v in params.items())
    tag = urllib.parse.quote(f"⚡ XHTTP LTE #{idx}")
    return f"{head}?{new_qs}#{tag}"

def load_extra_nodes() -> list[str]:
    if not os.path.exists(EXTRA_FILE):
        return []
    with open(EXTRA_FILE, encoding="utf-8") as f:
        return [
            ln.strip() for ln in f
            if ln.strip() and not ln.strip().startswith("#")
        ][:2]

def build_sub(decoded_text: str) -> str:
    lines = [ln.strip() for ln in decoded_text.splitlines() if ln.strip()]
    xhttp_raw = [ln for ln in lines if "type=xhttp" in ln]
    rest_raw = [ln for ln in lines if "type=xhttp" not in ln]

    tuned_xhttp = [tune_vless_xhttp(ln, i + 1) for i, ln in enumerate(xhttp_raw)]
    extra = load_extra_nodes()
    pool = (tuned_xhttp + extra) if tuned_xhttp else (rest_raw + extra)

    out = []
    seen = set()
    for ln in pool:
        if ln not in seen:
            seen.add(ln)
            out.append(ln)
    return "\n".join(out)

def fetch_curl(hdr: dict) -> str:
    cmd = ["curl", "-4", "-sS", "--connect-timeout", "6", "--max-time", "12"]
    for k, v in hdr.items():
        cmd.extend(["-H", f"{k}: {v}"])
    cmd.append(SRC_URL)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=16)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or f"curl exit {res.returncode}")
    return res.stdout.strip()

def fetch_urllib(hdr: dict) -> str:
    req = urllib.request.Request(SRC_URL, headers=hdr)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8", errors="ignore").strip()

result = ""
for hdr in HEADERS_LIST:
    ua = hdr.get("User-Agent", "unknown")
    raw = ""
    try:
        raw = fetch_curl(hdr)
    except Exception as e1:
        try:
            raw = fetch_urllib(hdr)
        except Exception as e2:
            print(f"[{ua}] fail: {e1} | {e2}")
            continue
    decoded = decode_sub(raw)
    if decoded:
        result = build_sub(decoded)
        print(f"[{ua}] OK, lines={len(result.splitlines())}")
        break

if not result:
    print("Source unreachable; keeping current sub.txt")
    raise SystemExit(0)

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(result + "\n")

print("Updated sub.txt, lines:", len(result.splitlines()))

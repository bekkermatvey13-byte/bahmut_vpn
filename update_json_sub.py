import base64
import subprocess
import urllib.request

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"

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

def is_real_sub(decoded: str) -> bool:
    lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
    if not lines:
        return False
    if len(lines) == 1 and "App%20not%20supported" in lines[0]:
        return False
    return True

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
    if is_real_sub(decoded):
        lines = []
        seen = set()
        for ln in decoded.splitlines():
            s = ln.strip()
            if s and "App%20not%20supported" not in s and s not in seen:
                seen.add(s)
                lines.append(s)
        if lines:
            result = "\n".join(lines)
            print(f"[{ua}] OK, lines={len(lines)}")
            break

if not result:
    print("Source unreachable or placeholder returned; keeping current sub.txt")
    raise SystemExit(0)

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(result + "\n")

print("Updated sub.txt, lines:", len(result.splitlines()))

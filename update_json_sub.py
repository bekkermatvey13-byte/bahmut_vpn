import base64
import os
import subprocess
import urllib.request

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"
EXTRA_SUBS_FILE = "extra_subs.txt"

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

def fetch_url_raw(url: str, hdr: dict) -> str:
    cmd = ["curl", "-4", "-sS", "--connect-timeout", "6", "--max-time", "12"]
    for k, v in hdr.items():
        cmd.extend(["-H", f"{k}: {v}"])
    cmd.append(url)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=16)
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    req = urllib.request.Request(url, headers=hdr)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8", errors="ignore").strip()

def fetch_primary() -> list[str]:
    for hdr in HEADERS_LIST:
        ua = hdr.get("User-Agent", "unknown")
        try:
            raw = fetch_url_raw(SRC_URL, hdr)
        except Exception as e:
            print(f"[primary {ua}] fail: {e}")
            continue
        decoded = decode_sub(raw)
        if is_real_sub(decoded):
            lines = [
                ln.strip() for ln in decoded.splitlines()
                if ln.strip() and "App%20not%20supported" not in ln
            ]
            if lines:
                print(f"[primary {ua}] OK, lines={len(lines)}")
                return lines
    return []

def fetch_extra_subs() -> list[str]:
    if not os.path.exists(EXTRA_SUBS_FILE):
        return []
    with open(EXTRA_SUBS_FILE, encoding="utf-8") as f:
        entries = [
            ln.strip() for ln in f
            if ln.strip() and not ln.strip().startswith("#")
        ]
    collected = []
    for item in entries:
        if "://" in item and not item.startswith(("http://", "https://")):
            collected.append(item)
            continue
        ok = False
        for hdr in HEADERS_LIST:
            try:
                raw = fetch_url_raw(item, hdr)
                decoded = decode_sub(raw)
                if is_real_sub(decoded):
                    for ln in decoded.splitlines():
                        s = ln.strip()
                        if s and "App%20not%20supported" not in s:
                            collected.append(s)
                    ok = True
                    break
            except Exception:
                continue
        if not ok:
            print(f"[extra] fail or empty: {item[:60]}")
    return collected

primary_lines = fetch_primary()
if not primary_lines:
    print("Primary source unreachable or placeholder returned; keeping current sub.txt")
    raise SystemExit(0)

all_lines = primary_lines + fetch_extra_subs()
deduped = []
seen = set()
for ln in all_lines:
    if ln not in seen:
        seen.add(ln)
        deduped.append(ln)

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(deduped) + "\n")

print("Updated sub.txt, lines:", len(deduped))

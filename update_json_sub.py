import base64
import os
import subprocess
import urllib.request

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"
LAST_GOOD = ".last_good_sub.txt"
MANUAL_SRC = "raw_sub.txt"

headers_list = [
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "v2rayNG/1.8.23"},
]


def prioritize_xhttp(text):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) <= 1 or not any("vless://" in ln or "vmess://" in ln or "trojan://" in ln or "ss://" in ln for ln in lines):
        return text.strip()
    xhttp_lines = [ln for ln in lines if "type=xhttp" in ln]
    other_lines = [ln for ln in lines if "type=xhttp" not in ln]
    return "\n".join(xhttp_lines + other_lines)

def decode_if_needed(text):
    text = text.strip()
    if not text:
        return ""
    cur = text
    for _ in range(2):
        if "vless://" in cur or "vmess://" in cur or "trojan://" in cur or "ss://" in cur or '"outbounds"' in cur:
            return cur
        try:
            dec = base64.b64decode(cur + "=" * (-len(cur) % 4)).decode("utf-8", errors="ignore").strip()
            if dec and any(k in dec for k in ("vless://", "vmess://", "trojan://", "ss://", "://", "{", "[")):
                cur = dec
            else:
                break
        except Exception:
            break
    return cur

def fetch_with_curl(hdr):
    cmd = ["curl", "-4", "-sS", "--connect-timeout", "5", "--max-time", "10"]
    for k, v in hdr.items():
        cmd.extend(["-H", f"{k}: {v}"])
    cmd.append(SRC_URL)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=14)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or f"curl exit {res.returncode}")
    return res.stdout.strip()

def fetch_with_urllib(hdr):
    req = urllib.request.Request(SRC_URL, headers=hdr)
    with urllib.request.urlopen(req, timeout=8) as resp:
        return resp.read().decode("utf-8", errors="ignore").strip()

fetched = ""

if os.path.exists(MANUAL_SRC):
    with open(MANUAL_SRC, encoding="utf-8") as f:
        manual_raw = f.read().strip()
    decoded_manual = decode_if_needed(manual_raw)
    if decoded_manual:
        fetched = decoded_manual
        print("Loaded from raw_sub.txt, bytes:", len(fetched))

if not fetched:
    for hdr in headers_list:
        ua = hdr.get("User-Agent")
        raw = ""
        try:
            raw = fetch_with_curl(hdr)
        except Exception as e_curl:
            try:
                raw = fetch_with_urllib(hdr)
            except Exception as e_url:
                print(f"[{ua}] fail: curl={e_curl} | urllib={e_url}")
                continue
        decoded = decode_if_needed(raw)
        if decoded:
            fetched = decoded
            print(f"[{ua}] OK, bytes={len(fetched)}")
            break

if not fetched:
    if os.path.exists(LAST_GOOD):
        with open(LAST_GOOD, encoding="utf-8") as f:
            cached = f.read().strip()
        if cached:
            cached = prioritize_xhttp(cached)
            with open("sub.txt", "w", encoding="utf-8") as out:
                out.write(cached + "\n")
            print("Source unreachable; restored cached good subscription to sub.txt")
            raise SystemExit(0)
    print("Source unreachable; keeping existing sub.txt")
    raise SystemExit(0)

with open(LAST_GOOD, "w", encoding="utf-8") as f:
    f.write(fetched + "\n")

fetched = prioritize_xhttp(fetched)
with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(fetched + "\n")

print("Updated sub.txt directly from source, bytes:", len(fetched))

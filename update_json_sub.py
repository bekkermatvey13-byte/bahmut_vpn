import base64
import os
import subprocess
import urllib.request

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"
LAST_GOOD = ".last_good_sub.txt"

headers_list = [
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "v2rayNG/1.8.23"},
]

proxies_list = [
    ("http://127.0.0.1:10809", "http://127.0.0.1:10809"),
    ("socks5h://127.0.0.1:10808", "socks5h://127.0.0.1:10808"),
    (None, None),
]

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

def fetch_with_curl(hdr, proxy_url):
    cmd = ["curl", "-4", "-sS", "--connect-timeout", "5", "--max-time", "10"]
    if proxy_url:
        cmd.extend(["-x", proxy_url])
    for k, v in hdr.items():
        cmd.extend(["-H", f"{k}: {v}"])
    cmd.append(SRC_URL)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=14)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or f"curl exit {res.returncode}")
    return res.stdout.strip()

def fetch_with_urllib(hdr, http_proxy):
    opener = urllib.request.build_opener()
    if http_proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": http_proxy, "https": http_proxy})
        )
    req = urllib.request.Request(SRC_URL, headers=hdr)
    with opener.open(req, timeout=8) as resp:
        return resp.read().decode("utf-8", errors="ignore").strip()

fetched = ""
for proxy_curl, proxy_url in proxies_list:
    p_label = proxy_curl or "DIRECT"
    for hdr in headers_list:
        ua = hdr.get("User-Agent")
        raw = ""
        try:
            raw = fetch_with_curl(hdr, proxy_curl)
        except Exception as e_curl:
            try:
                raw = fetch_with_urllib(hdr, proxy_url)
            except Exception as e_url:
                print(f"[{p_label} | {ua}] fail: curl={e_curl} | urllib={e_url}")
                continue
        decoded = decode_if_needed(raw)
        if decoded:
            fetched = decoded
            print(f"[{p_label} | {ua}] OK, bytes={len(fetched)}")
            break
    if fetched:
        break

if not fetched:
    if os.path.exists(LAST_GOOD):
        with open(LAST_GOOD, encoding="utf-8") as f:
            cached = f.read().strip()
        if cached:
            with open("sub.txt", "w", encoding="utf-8") as out:
                out.write(cached + "\n")
            print("Source unreachable; restored cached good subscription to sub.txt")
            raise SystemExit(0)
    print("Source unreachable; keeping existing sub.txt")
    raise SystemExit(0)

with open(LAST_GOOD, "w", encoding="utf-8") as f:
    f.write(fetched + "\n")

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(fetched + "\n")

print("Updated sub.txt directly from source, bytes:", len(fetched))

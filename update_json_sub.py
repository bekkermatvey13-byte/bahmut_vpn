import base64
import urllib.request

SRC_URL = "https://us-east.bltscdn.com/v2/500d14b8-801e-437f-96b1-af08d9bc54af"

headers_list = [
    {"User-Agent": "HiddifyNext/2.5.7 (Android)", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "Happ/2.0.0", "x-hwid": "1234567890abcdef"},
    {"User-Agent": "v2rayNG/1.8.23"},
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

fetched = ""
for hdr in headers_list:
    try:
        req = urllib.request.Request(SRC_URL, headers=hdr)
        raw = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="ignore").strip()
        decoded = decode_if_needed(raw)
        if decoded:
            fetched = decoded
            print(f"Fetched source subscription using {hdr.get('User-Agent')}")
            break
    except Exception as e:
        print("Fetch error:", e)

if not fetched:
    print("No fresh subscription fetched; keeping existing sub.txt")
    raise SystemExit(0)

with open("sub.txt", "w", encoding="utf-8") as f:
    f.write(fetched + "\n")

print("Wrote raw/decoded source subscription to sub.txt, bytes:", len(fetched))

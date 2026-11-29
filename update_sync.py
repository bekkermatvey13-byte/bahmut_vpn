with open("sync.py", "r", encoding="utf-8") as f:
    src = f.read()
src = src.replace("MAX_NODES = 16", "MAX_NODES = 20")
lines = [l for l in src.splitlines() if "merate(sel, 1)]" not in l]
for i, l in enumerate(lines):
    if l.strip().startswith("out = [") and "enumerate(sel, 1)" in l:
        lines[i] = 'out = [f"{u.split(\'#\',1)[0]}#{quote(f\'Бахмут VPN UA 🇺🇦 #{i}\')}" for i, u in enumerate(sel, 1)]'
with open("sync.py", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

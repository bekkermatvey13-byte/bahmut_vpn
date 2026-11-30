#!/data/data/com.termux/files/usr/bin/bash
cd "$HOME/bahmut_vpn" || exit 1
BEFORE=$(sha256sum sub.txt 2>/dev/null | awk '{print $1}')
python3 update_json_sub.py >> cron_update.log 2>&1
AFTER=$(sha256sum sub.txt 2>/dev/null | awk '{print $1}')
if [ -n "$AFTER" ] && [ "$BEFORE" != "$AFTER" ]; then
    git add sub.txt
    git commit -m "Sync fresh servers from source sub" >> cron_update.log 2>&1
    git push -f origin main >> cron_update.log 2>&1
fi

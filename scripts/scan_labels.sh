#!/system/bin/sh
OUT=/data/local/tmp/labels.txt
: > $OUT
pm list packages -3 -f 2>/dev/null | sed 's/^package://' > /data/local/tmp/pkgs.txt
while IFS= read -r line; do
  APK=${line%%=*}
  P=${line##*=}
  [ -f "$APK" ] || continue
  L=$(/data/local/tmp/aapt/aapt-arm-pie dump badging "$APK" 2>/dev/null | sed -n "s/^application-label://p" | head -1 | tr -d "'")
  echo "$P|$L" >> $OUT
done < /data/local/tmp/pkgs.txt
echo "SCAN_DONE" >> $OUT

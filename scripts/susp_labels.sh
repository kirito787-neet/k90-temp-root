#!/system/bin/sh
OUT=/data/local/tmp/susp.txt
: > $OUT
for P in com.a7m3p9xv.t6qk2z8.app com.clwivk.ccgunmzg com.bcjsib.ugzw \
         com.f7da5431b8.be78b4ea48.h95a5f4f2120260226.rt45 com.c2vl.peace \
         com.clggjv.xcjfmd.ffo pxb7.com newmanwa.com gjzs.online uni.UNIG1DD0AAE \
         uni.UNI628D33B com.yfoo.lemonmusic io.github.qishui.automix; do
  APK=$(pm path "$P" 2>/dev/null | head -1 | sed 's/^package://')
  [ -f "$APK" ] || { echo "$P|NOT_INSTALLED" >> $OUT; continue; }
  L=$(/data/local/tmp/aapt/aapt-arm-pie dump badging "$APK" 2>/dev/null | sed -n "s/^application-label://p" | head -1 | tr -d "'")
  echo "$P|$L" >> $OUT
done
echo "DONE" >> $OUT

#!/system/bin/sh
# stage2: 只跑 post-fs-data（会拉起 zygiskd daemon），不跑 services 阶段以免被 exit
LOG=/data/local/tmp/stage2.log
exec >$LOG 2>&1
echo "== stage2 $(date) =="
rm -f /data/adb/zygisksu/.abort_msg
export ZYGISK_ENABLED=1
timeout 90 ksud post-fs-data
echo "post-fs-data rc=$?"
sleep 2
echo "-- ps zygisk --"
ps -A -o PID,USER,NAME | grep -iE "zygisk"
echo "-- abort --"
cat /data/adb/zygisksu/.abort_msg 2>/dev/null || echo "(no abort file)"
echo "== done =="

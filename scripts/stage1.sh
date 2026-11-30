#!/system/bin/sh
# stage1: 触发模块 post-fs-data / service 阶段，启动 Zygisk Next 守护
LOG=/data/local/tmp/stage1.log
exec >$LOG 2>&1
echo "== stage1 $(date) =="
echo "ksud=$(command -v ksud)"
timeout 60 ksud post-fs-data
echo "post-fs-data rc=$?"
timeout 60 ksud services
echo "services rc=$?"
sleep 1
echo "-- ps --"
ps -A -o PID,NAME | grep -iE "zygisk|shamiko"
echo "-- zygisksu dir --"
ls -la /data/adb/zygisksu 2>&1
echo "== done =="

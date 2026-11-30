LOG=/dev/p5.log
rm -f /dev/.k90d2
id > $LOG 2>&1
cp /data/local/tmp/su_min /dev/su_min 2>>$LOG
chmod 755 /dev/su_min
setsid /dev/su_min --serve --sock /dev/.k90d2 >> /dev/k90d.log 2>&1 &
sleep 3
chmod 666 /dev/.k90d2
ls -l /dev/.k90d2 >> $LOG 2>&1
T=/sys/kernel/tracing
echo 1 > $T/events/kmem/enable
echo "kmem=$(cat $T/events/kmem/enable)" >> $LOG 2>&1
echo DONE >> $LOG

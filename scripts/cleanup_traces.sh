#!/system/bin/sh
# cleanup: 清掉本次与历史利用留下的可读痕迹（保留 timer2 供重放）
DT=/data/local/tmp
cd $DT || exit 1
rm -f t.log stage1.sh stage1.log stage2.sh stage2.log pfd.log \
      scan_labels.sh susp_labels.sh labels.txt susp.txt pkgs.txt \
      ruru.xml r2.xml r1.png r2.png r3.png r4.png r5.png r6.png r7.png r8.png \
      98260.log e15000.log e20000.log e30000.log pc98260-app-*.log \
      k90cmds.sh c.log s.log
rm -rf $DT/cve98260 $DT/cve98260-app
ls -la $DT | grep -iE 'timer2|su_min|ksud|\.log' 
echo "CLEAN_DONE"

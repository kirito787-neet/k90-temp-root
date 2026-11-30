/*
 * k90_post.h —— 后利用契约
 *
 * 任何 PoC 在拿到内核任意写 / cred 覆写之后，只需要调用一次 k90_post()。
 * 这一层把「已经有 root」变成「root 可用且可验证」，PoC 本身不用关心落盘和通道。
 *
 * 契约:
 *   k90_post() 返回 0  -> 内核视角 uid 已是 0，marker 已写，守护已起
 *   k90_post() 返回 -1 -> 未拿到 root，或拿到但被 SELinux 挡住
 * 验证:
 *   adb shell ls -l /data/local/tmp/.k90root   属主应为 root
 */
#ifndef K90_POST_H
#define K90_POST_H

#ifdef __cplusplus
extern "C" {
#endif

int k90_post(void);

/* 只做检查不产生副作用，用于软重启后确认补丁是否还活着 */
int k90_alive(void);

#ifdef __cplusplus
}
#endif

#endif

/*
 * ksu_probe.c —— 探测 KernelSU 内核模块是否存在
 *
 * KernelSU 管理器就是靠这个 prctl 接口判断"已安装/未安装"的：
 *   prctl(0xDEADC0DE, CMD_GET_VERSION, &version, 0, 0)
 * 模块在 -> 返回 0 且 version 非 0；模块不在 -> 返回 -1。
 *
 * 编译: ./build.sh ksu_probe.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#define KERNEL_SU_OPTION 0xDEADC0DE
#define CMD_GET_VERSION 2

int main(void)
{
    unsigned int ver = 0;
    errno = 0;
    long r = prctl(KERNEL_SU_OPTION, CMD_GET_VERSION, &ver, 0, 0);
    printf("uid=%d\n", (int)getuid());
    printf("prctl(0xDEADC0DE, GET_VERSION) -> ret=%ld errno=%d (%s) version=%u\n",
           r, errno, r < 0 ? strerror(errno) : "ok", ver);

    if (r == 0 && ver != 0) {
        printf("结论: KernelSU 内核模块已加载，版本 %u\n", ver);
        return 0;
    }
    printf("结论: KernelSU 内核模块未加载（管理器会显示「未安装」）\n");
    return 1;
}

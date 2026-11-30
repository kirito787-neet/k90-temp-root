/*
 * kgsl_probe.c —— 高通 kgsl (Adreno) GPU 驱动 ioctl 面探测
 *
 * 为什么做这个：surface_probe 显示 22 个内核入口只剩 /dev/kgsl-3d0（0666，system:system）
 * 对 uid 2000 开放。kgsl 是整个内核里唯一还能从 shell 域触达的子系统，也是历史上
 * CVE 最密集的地方（CVE-2020-11239 / CVE-2021-1905 / CVE-2022-22071 / CVE-2023-33063 等）。
 *
 * 这个程序只做一件事：按公开 ABI 逐个发 ioctl，把返回值和拿到的数据打出来。
 * 目的是画出「哪些 ioctl 对我们开放」，不是利用。不发 command buffer，不触发 GPU 执行，
 * 不会让驱动崩。
 *
 * 编译: ./build.sh kgsl_probe.c
 * 运行: adb push kgsl_probe /data/local/tmp/kgsl_probe && adb shell chmod 755 ... && 执行
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#define KGSL_IOC_TYPE 0x09

/* 以下结构布局取自公开的 msm_kgsl.h (freedreno / mesa 侧维护的 ABI 副本) */
struct kgsl_device_getproperty {
    unsigned int type;
    void *value;
    size_t sizebytes;
};

struct kgsl_version {
    unsigned int drv_major;
    unsigned int drv_minor;
    unsigned int dev_major;
    unsigned int dev_minor;
};

struct kgsl_gpuobj_alloc {
    uint64_t size;
    uint64_t flags;
    uint64_t va;
    uint64_t mmapsize;
    uint64_t id;
    uint64_t metadata_len;
    uint64_t metadata;
};

struct kgsl_gpuobj_free {
    uint64_t flags;
    uint64_t id;
};

struct kgsl_gpuobj_info {
    uint64_t gpuaddr;
    uint64_t va;
    uint64_t size;
    uint64_t flags;
    uint64_t id;
};

#define IOCTL_KGSL_DEVICE_ID \
    _IOR(KGSL_IOC_TYPE, 0x02, unsigned int)
#define IOCTL_KGSL_DEVICE_GETPROPERTY \
    _IOWR(KGSL_IOC_TYPE, 0x13, struct kgsl_device_getproperty)
#define IOCTL_KGSL_GPUOBJ_ALLOC \
    _IOWR(KGSL_IOC_TYPE, 0x44, struct kgsl_gpuobj_alloc)
#define IOCTL_KGSL_GPUOBJ_FREE \
    _IOWR(KGSL_IOC_TYPE, 0x45, struct kgsl_gpuobj_free)
#define IOCTL_KGSL_GPUOBJ_INFO \
    _IOWR(KGSL_IOC_TYPE, 0x46, struct kgsl_gpuobj_info)

#define KGSL_PROP_VERSION     0x8
#define KGSL_PROP_MMU_ENABLE  0x6
#define KGSL_PROP_UCHE_GMEM_VADDR 0xF

#define KGSL_MEMFLAGS_GPUREADONLY 0x01000000ULL

static const char *errname(int e)
{
    switch (e) {
    case 0: return "OK";
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case EINVAL: return "EINVAL";
    case ENOTTY: return "ENOTTY";
    case ENODEV: return "ENODEV";
    case ENOMEM: return "ENOMEM";
    case EBUSY: return "EBUSY";
    case EFAULT: return "EFAULT";
    default: return NULL;
    }
}

static void show(const char *name, long r)
{
    int e = errno;
    const char *n = errname(e);
    char b[16];
    if (!n) {
        snprintf(b, sizeof(b), "E%d", e);
        n = b;
    }
    printf("  %-26s ret=%-3ld %s\n", name, r, r < 0 ? n : "");
}

int main(void)
{
    printf("kgsl probe  uid=%d\n\n", (int)getuid());

    int fd = open("/dev/kgsl-3d0", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("open 失败: %s\n", strerror(errno));
        return 1;
    }
    printf("open  /dev/kgsl-3d0    OK\n\n");
    errno = 0;

    /* 1. 设备号 —— 最轻的探针，只读一个 int */
    unsigned int devid = 0;
    long r = ioctl(fd, IOCTL_KGSL_DEVICE_ID, &devid);
    show("DEVICE_ID", r);
    if (r == 0)
        printf("      -> device id = %u\n", devid);

    /* 2. 驱动/设备版本 */
    struct kgsl_version v;
    memset(&v, 0, sizeof(v));
    struct kgsl_device_getproperty gp;
    gp.type = KGSL_PROP_VERSION;
    gp.value = &v;
    gp.sizebytes = sizeof(v);
    errno = 0;
    r = ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &gp);
    show("GETPROPERTY(VERSION)", r);
    if (r == 0)
        printf("      -> drv %u.%u  dev %u.%u\n", v.drv_major, v.drv_minor,
               v.dev_major, v.dev_minor);

    /* 3. MMU 是否启用 —— 决定 GPU 虚拟地址空间是否可用 */
    unsigned int mmu = 0;
    gp.type = KGSL_PROP_MMU_ENABLE;
    gp.value = &mmu;
    gp.sizebytes = sizeof(mmu);
    errno = 0;
    r = ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &gp);
    show("GETPROPERTY(MMU_ENABLE)", r);
    if (r == 0)
        printf("      -> mmu = %u\n", mmu);

    /* 4. GPUOBJ_ALLOC —— 这是真正的攻击面入口。
       能分配对象说明 kgsl 的 memdesc / 页表路径对我们开放，
       历史上的 UAF 基本都在这条链上。 */
    struct kgsl_gpuobj_alloc al;
    memset(&al, 0, sizeof(al));
    al.size = 4096;
    al.flags = KGSL_MEMFLAGS_GPUREADONLY;
    errno = 0;
    r = ioctl(fd, IOCTL_KGSL_GPUOBJ_ALLOC, &al);
    show("GPUOBJ_ALLOC", r);
    if (r == 0) {
        printf("      -> id=%llu gpuaddr=0x%llx mmapsize=0x%llx\n",
               (unsigned long long)al.id,
               (unsigned long long)al.va,
               (unsigned long long)al.mmapsize);

        /* 5. 查询刚分配的对象 —— 验证句柄真的可用 */
        struct kgsl_gpuobj_info info;
        memset(&info, 0, sizeof(info));
        info.id = al.id;
        errno = 0;
        r = ioctl(fd, IOCTL_KGSL_GPUOBJ_INFO, &info);
        show("GPUOBJ_INFO", r);
        if (r == 0)
            printf("      -> gpuaddr=0x%llx size=%llu flags=0x%llx\n",
                   (unsigned long long)info.gpuaddr,
                   (unsigned long long)info.size,
                   (unsigned long long)info.flags);

        /* 6. 释放，保持设备状态干净 */
        struct kgsl_gpuobj_free fr;
        memset(&fr, 0, sizeof(fr));
        fr.id = al.id;
        errno = 0;
        r = ioctl(fd, IOCTL_KGSL_GPUOBJ_FREE, &fr);
        show("GPUOBJ_FREE", r);
    }

    close(fd);
    printf("\n完成。ERRNO 判读: EACCES/EPERM=SELinux 挡；"
           "ENOTTY=该内核无此 ioctl；EINVAL=参数不符(说明走到了驱动内部)\n");
    return 0;
}

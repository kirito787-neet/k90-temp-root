/*
 * drm_probe.c —— MSM DRM (msm_drm) ioctl 面探测
 *
 * 背景：/dev/kgsl-3d0 虽然是 0666，但 ioctl 返回 ENODEV（kgsl 兼容层未初始化），
 * 而 /dev/dri/card0 与 renderD128 同样是 0666 且挂在 graphics_device 域上。
 * Android 15 起高通把显示/内存分配主路径移到 DRM，kgsl 退化成兼容层 ——
 * 所以真正宽的面是 DRM，不是 kgsl。
 *
 * 只做三件事：读驱动版本、读 capability、试一次 GEM 分配。
 * 不提交 command buffer，不触碰 fence，不会让 display 崩。
 *
 * 编译: ./build.sh drm_probe.c
 * 运行: adb push drm_probe /data/local/tmp/ && adb shell chmod 755 ... && 执行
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

#define DRM_IOCTL_BASE 'd'
#define DRM_COMMAND_BASE 0x40

#define DRM_IOWR(nr, type) _IOWR(DRM_IOCTL_BASE, nr, type)
#define DRM_IOW(nr, type)  _IOW(DRM_IOCTL_BASE, nr, type)

struct drm_version {
    int version_major;
    int version_minor;
    int version_patchlevel;
    size_t name_len;
    char *name;
    size_t date_len;
    char *date;
    size_t desc_len;
    char *desc;
};

struct drm_get_cap {
    uint64_t capability;
    uint64_t value;
};

struct drm_gem_close {
    uint32_t handle;
    uint32_t pad;
};

/* 高通 MSM 私有 GEM 分配。定义取自公开的 msm_drm.h */
struct drm_msm_gem_new {
    uint32_t size;
    uint32_t flags;
    uint32_t handle;
};

#define DRM_IOCTL_VERSION      DRM_IOWR(0x00, struct drm_version)
#define DRM_IOCTL_GET_CAP      DRM_IOWR(0x0c, struct drm_get_cap)
#define DRM_IOCTL_GEM_CLOSE    DRM_IOW(0x09, struct drm_gem_close)
#define DRM_IOCTL_MSM_GEM_NEW  DRM_IOWR(DRM_COMMAND_BASE + 0x01, struct drm_msm_gem_new)

/* MSM_BO_* 标志 */
#define MSM_BO_SCANOUT       0x00000001
#define MSM_BO_GPU_READONLY  0x00000002
#define MSM_BO_CACHED        0x00010000

static const char *en(int e)
{
    switch (e) {
    case 0: return "OK";
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case EINVAL: return "EINVAL";
    case ENOTTY: return "ENOTTY";
    case ENODEV: return "ENODEV";
    case ENOMEM: return "ENOMEM";
    case ENOENT: return "ENOENT";
    default: return NULL;
    }
}

static void show(const char *n, long r)
{
    int e = errno;
    const char *s = en(e);
    char b[16];
    if (!s) { snprintf(b, sizeof(b), "E%d", e); s = b; }
    printf("  %-24s ret=%-3ld %s\n", n, r, r < 0 ? s : "");
}

static void probe(const char *path)
{
    printf("\n===== %s =====\n", path);
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("  open 失败: %s\n", strerror(errno));
        return;
    }
    printf("  open                     OK\n");

    /* 驱动身份：DRM_IOCTL_VERSION 是唯一无副作用的入口 */
    char name[64] = {0}, date[64] = {0}, desc[128] = {0};
    struct drm_version v;
    memset(&v, 0, sizeof(v));
    v.name = name; v.name_len = sizeof(name) - 1;
    v.date = date; v.date_len = sizeof(date) - 1;
    v.desc = desc; v.desc_len = sizeof(desc) - 1;
    errno = 0;
    long r = ioctl(fd, DRM_IOCTL_VERSION, &v);
    show("VERSION", r);
    if (r == 0) {
        printf("      -> %s %d.%d.%d  date=%s\n", name,
               v.version_major, v.version_minor, v.version_patchlevel, date);
        printf("      -> %s\n", desc);
    }

    /* capability：确认 GEM / 同步对象能力是否对非特权进程开放 */
    struct drm_get_cap cap;
    memset(&cap, 0, sizeof(cap));
    cap.capability = 0x1; /* DRM_CAP_DUMB_BUFFER */
    errno = 0;
    r = ioctl(fd, DRM_IOCTL_GET_CAP, &cap);
    show("GET_CAP(DUMB_BUFFER)", r);
    if (r == 0)
        printf("      -> value=%llu\n", (unsigned long long)cap.value);

    /* 真正的攻击面入口：GEM 分配。历史上的 msm_gem UAF / 越界都在这条链上。
       用 4KB + 只读 GPU 标志，最小副作用。 */
    struct drm_msm_gem_new gem;
    memset(&gem, 0, sizeof(gem));
    gem.size = 4096;
    gem.flags = MSM_BO_GPU_READONLY;
    errno = 0;
    r = ioctl(fd, DRM_IOCTL_MSM_GEM_NEW, &gem);
    show("MSM_GEM_NEW(4K)", r);
    if (r == 0) {
        printf("      -> handle=%u   handle 可用即 GEM 路径对我们开放\n", gem.handle);
        struct drm_gem_close cl;
        memset(&cl, 0, sizeof(cl));
        cl.handle = gem.handle;
        errno = 0;
        r = ioctl(fd, DRM_IOCTL_GEM_CLOSE, &cl);
        show("GEM_CLOSE", r);
    }

    close(fd);
}

int main(void)
{
    printf("drm probe  uid=%d\n", (int)getuid());
    probe("/dev/dri/card0");
    probe("/dev/dri/renderD128");
    printf("\n判读: ENOTTY=无此 ioctl 或驱动不支持；EACCES/EPERM=SELinux；"
           "EINVAL=参数校验；OK=路径开放\n");
    return 0;
}

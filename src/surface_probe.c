/*
 * surface_probe.c —— 内核攻击面可达性探测器 (aarch64)
 *
 * 作用：以当前 uid/域（通常 uid=2000, u:r:shell:s0）逐项尝试打开内核子系统入口，
 * 把 errno 原样打出来。临时 root 的可行性完全取决于这张表 —— 一个 EPERM 就说明
 * 这条面从 shell 域根本进不去，后面写多少 PoC 都是空转。
 *
 * 只做 open/setup 级别探测，不触发实际内核逻辑，不改状态、不会 panic。
 *
 * 编译:
 *   ./build.sh surface_probe.c
 * 运行:
 *   adb push surface_probe /data/local/tmp/
 *   adb shell chmod 755 /data/local/tmp/surface_probe
 *   adb shell /data/local/tmp/surface_probe
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <linux/netlink.h>

/* aarch64 通用 syscall 号。bionic 各版本头文件不一致，显式兜底，避免编译期缺失。 */
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_bpf
#define __NR_bpf 280
#endif
#ifndef __NR_userfaultfd
#define __NR_userfaultfd 282
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
#ifndef NETLINK_NETFILTER
#define NETLINK_NETFILTER 12
#endif

/* 内核按 attr.size 拷贝，这里给足 256 字节缓冲但只声明 112（PERF_ATTR_SIZE_VER5），
   声明更大内核会返回 E2BIG */
struct perf_event_attr_probe {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint8_t  rest[256];
};

struct io_uring_params_probe {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features;
    uint32_t wq_fd, resv[3];
    uint32_t sq_off[10];
    uint32_t cq_off[10];
    uint8_t  pad[64]; /* 内核结构 120 字节，缓冲给到 184，防越写 */
};

struct open_how_probe {
    uint64_t flags, mode, resolve;
};

static int g_total, g_ok;

/* bionic 没有 strerrorname_np，自己映射常用几个；未覆盖的打印数字，信息不丢 */
static const char *errname(int e)
{
    switch (e) {
    case 0:     return "OK";
    case EPERM: return "EPERM";
    case EACCES:return "EACCES";
    case ENOSYS:return "ENOSYS";
    case EINVAL:return "EINVAL";
    case ENODEV:return "ENODEV";
    case ENOENT:return "ENOENT";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case EBUSY: return "EBUSY";
    case ENOMEM:return "ENOMEM";
    case E2BIG: return "E2BIG";
    case EAGAIN:return "EAGAIN";
    default:    return NULL;
    }
}

static void print_row(const char *name, long ret, int err, const char *extra)
{
    char eb[16];
    const char *en = errname(err);
    if (!en) {
        snprintf(eb, sizeof(eb), "E%d", err);
        en = eb;
    }
    g_total++;
    if (ret >= 0) {
        g_ok++;
        printf("  [ OK   ] %-32s %s\n", name, extra ? extra : "");
    } else {
        printf("  [ %-6s] %-32s %s\n", en, name, extra ? extra : "");
    }
}

/* 返回值是 fd 的项，探测完必须关掉，否则后面同一子系统可能被自己占满 */
static void report_fd(const char *name, long fd, const char *extra)
{
    int e = errno;
    print_row(name, fd, e, extra);
    if (fd > 2)
        close((int)fd);
}

/* 返回值是 id / 句柄的项（msgget/shmget/add_key/unshare），绝不能当 fd 关 */
static void report_val(const char *name, long v, const char *extra)
{
    print_row(name, v, errno, extra);
}

int main(void)
{
    struct utsname u;
    char buf[256];

    if (uname(&u) == 0)
        printf("kernel: %s %s\n", u.release, u.machine);
    printf("uid=%d euid=%d\n\n", (int)getuid(), (int)geteuid());

    puts("-- 内存管理 / 堆 --");
    {
        struct io_uring_params_probe p;
        memset(&p, 0, sizeof(p));
        report_fd("io_uring_setup", syscall(__NR_io_uring_setup, 8, &p), NULL);
    }
    {
        /* flags=0 表示不限制 UFFD_USER_MODE_ONLY，能开即说明 unprivileged_userfaultfd 放行 */
        report_fd("userfaultfd", syscall(__NR_userfaultfd, 0), "竞态窗口制造器");
    }
    {
        long r = unshare(CLONE_NEWUSER);
        int e = errno;
        if (r == 0)
            report_val("unshare(CLONE_NEWUSER)", 0, "已进入新 userns，攻击面放大");
        else
            print_row("unshare(CLONE_NEWUSER)", -1, e, NULL);
    }
    report_fd("memfd_create", syscall(SYS_memfd_create, "probe", 0), "堆喷载体");

    puts("\n-- BPF / 跟踪 --");
    {
        union {
            char raw[128];
            struct { uint32_t map_type, key_size, value_size, max_entries, map_flags; } m;
        } attr;
        memset(&attr, 0, sizeof(attr));
        attr.m.map_type = 1;      /* BPF_MAP_TYPE_HASH */
        attr.m.key_size = 4;
        attr.m.value_size = 4;
        attr.m.max_entries = 1;
        report_fd("bpf(BPF_MAP_CREATE)", syscall(__NR_bpf, 0, &attr, sizeof(attr)), NULL);
    }
    {
        struct perf_event_attr_probe a;
        memset(&a, 0, sizeof(a));
        a.type = 1;      /* PERF_TYPE_SOFTWARE */
        a.size = 112;    /* PERF_ATTR_SIZE_VER5 */
        a.config = 1;    /* PERF_COUNT_SW_CPU_CLOCK */
        report_fd("perf_event_open", syscall(SYS_perf_event_open, &a, 0, -1, -1, 0), NULL);
    }

    puts("\n-- 网络栈 --");
    report_fd("netlink NETLINK_NETFILTER",
              socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER), "nftables 入口");
    report_fd("netlink NETLINK_ROUTE", socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), NULL);
    report_fd("socket AF_PACKET", socket(AF_PACKET, SOCK_RAW, 0), NULL);
    report_fd("socket AF_INET SOCK_RAW", socket(AF_INET, SOCK_RAW, 0), NULL);
    report_fd("socket AF_VSOCK", socket(AF_VSOCK, SOCK_STREAM, 0), NULL);

    puts("\n-- 设备节点 --");
    {
        int fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            int ver = 0;
            ioctl(fd, _IOWR('b', 9, int), &ver);
            snprintf(buf, sizeof(buf), "binder 协议 v%d", ver);
            report_fd("/dev/binder", fd, buf);
        } else {
            report_fd("/dev/binder", -1, NULL);
        }
    }
    report_fd("/dev/kgsl-3d0", open("/dev/kgsl-3d0", O_RDWR | O_CLOEXEC), "GPU 驱动面，历史 CVE 最多");
    report_fd("/dev/ashmem", open("/dev/ashmem", O_RDWR | O_CLOEXEC), NULL);
    report_fd("/dev/dma_heap/system", open("/dev/dma_heap/system", O_RDWR | O_CLOEXEC), NULL);
    report_fd("/dev/ion", open("/dev/ion", O_RDWR | O_CLOEXEC), NULL);
    report_fd("/dev/fuse", open("/dev/fuse", O_RDWR | O_CLOEXEC), "FUSE 面");
    report_fd("/dev/vhost-vsock", open("/dev/vhost-vsock", O_RDWR | O_CLOEXEC), NULL);

    puts("\n-- 系统调用面 --");
    {
        struct open_how_probe how;
        memset(&how, 0, sizeof(how));
        how.flags = O_RDONLY;
        report_fd("openat2",
                  syscall(__NR_openat2, AT_FDCWD, "/system/build.prop", &how, sizeof(how)), NULL);
    }
    report_val("msgget(IPC_PRIVATE)", syscall(SYS_msgget, IPC_PRIVATE, 0600 | IPC_CREAT), NULL);
    report_val("shmget(IPC_PRIVATE)", syscall(SYS_shmget, IPC_PRIVATE, 4096, 0600 | IPC_CREAT), NULL);
    report_val("add_key(user)",
               syscall(SYS_add_key, "user", "probe", "x", (size_t)1, (unsigned)0xffffffff), NULL);

    printf("\n结论: %d/%d 个入口可达\n", g_ok, g_total);
    return 0;
}

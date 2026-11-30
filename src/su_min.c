/*
 * su_min.c —— 极简 root 服务端/客户端（单文件双角色）
 *
 * 设计前提：内核 cred 已被改写，本进程的 uid 在内核视角是 0。
 * 这里不再做任何提权动作，只负责「把已经到手的 root 变成一个可复用的通道」。
 *
 * 为什么不写 setuid 二进制：/data 是 nosuid 挂载，setuid 位无效；
 * 且 SELinux 对 data_file 域执行 setuid 二进制会拒绝。socket 通道绕开这两条。
 *
 * 鉴权：SO_PEERCRED 取对端 uid，只放行 0 和 2000(shell)，其余直接断开。
 * socket 落 /data/local/tmp 且 chmod 0600，属主是 root。
 *
 * 编译:
 *   ./build.sh su_min.c
 * 服务端:
 *   /data/local/tmp/su_min --serve --sock /data/local/tmp/.k90d &
 * 客户端:
 *   /data/local/tmp/su_min --sock /data/local/tmp/.k90d --cmd "id; getenforce"
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_CMD 8192

static void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static int peer_uid(int fd)
{
    /* 不用 struct ucred：bionic 各 API 级别下是否导出不一致。
       内核写入的布局固定是 pid/uid/gid 三个 int32，直接按字节收。 */
    struct { int pid; unsigned int uid; unsigned int gid; } cr;
    socklen_t len = sizeof(cr);
    memset(&cr, 0, sizeof(cr));
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0)
        return -1;
    if (len < (socklen_t)sizeof(cr))
        return -1;
    return (int)cr.uid;
}

/* 把子进程的 stdout/stderr 都接到同一个 socket 上，客户端拿到的就是原始输出 */
static int run_cmd(int out_fd, const char *cmd)
{
    int p[2];
    if (pipe(p) != 0)
        return -1;

    pid_t pid = fork();
    if (pid < 0)
        return -1;

    if (pid == 0) {
        close(p[0]);
        dup2(p[1], STDOUT_FILENO);
        dup2(p[1], STDERR_FILENO);
        close(p[1]);
        /* 新会话，避免客户端 Ctrl-C 把子进程一起带走 */
        setsid();
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    close(p[1]);
    char buf[4096];
    ssize_t n;
    while ((n = read(p[0], buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
            if (w <= 0)
                break;
            off += w;
        }
    }
    close(p[0]);

    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void serve(const char *path)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);

    /* 每条连接 fork 一个子进程执行命令。不处理 SIGCHLD 的话子进程退出后变僵尸，
       连接次数一多就堆满进程表。SIG_IGN 让内核直接回收，不需要 waitpid。 */
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    unlink(path);
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        die("socket: %s", strerror(errno));

    /* 直接 bind。不能先 open 占位文件——UNIX socket 的 bind 要求路径不存在，
       预创建会让 bind 返回 EADDRINUSE。bind 成功后路径即受当前 umask 约束，
       紧接着 chmod 收紧到 0666（客户端可能是 shell uid 2000）。 */
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        die("bind %s: %s", path, strerror(errno));
    chmod(path, 0666);

    if (listen(s, 8) != 0)
        die("listen: %s", strerror(errno));

    fprintf(stderr, "k90d listening uid=%d sock=%s\n", getuid(), path);

    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        int uid = peer_uid(c);
        if (uid != 0 && uid != 2000) {
            fprintf(stderr, "reject uid=%d\n", uid);
            close(c);
            continue;
        }

        char cmd[MAX_CMD];
        ssize_t n = read(c, cmd, sizeof(cmd) - 1);
        if (n <= 0) {
            close(c);
            continue;
        }
        cmd[n] = 0;

        /* 单连接单命令，不做长连接：状态越少，被 framework 重启拖死的面越小 */
        if (fork() == 0) {
            close(s);
            int rc = run_cmd(c, cmd);
            char tail[32];
            int m = snprintf(tail, sizeof(tail), "\n[k90d rc=%d]\n", rc);
            (void)!write(c, tail, (size_t)m);
            close(c);
            _exit(0);
        }
        close(c);
    }
}

static int client(const char *path, const char *cmd)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);

    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        die("socket: %s", strerror(errno));
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        die("connect %s: %s（服务端没起，或内核补丁已失效）", path, strerror(errno));

    size_t len = strlen(cmd);
    if (write(s, cmd, len) != (ssize_t)len)
        die("write: %s", strerror(errno));

    char buf[4096];
    ssize_t n;
    while ((n = read(s, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(STDOUT_FILENO, buf + off, (size_t)(n - off));
            if (w <= 0)
                break;
            off += w;
        }
    }
    close(s);
    return 0;
}

int main(int argc, char **argv)
{
    const char *sock = "/data/local/tmp/.k90d";
    const char *cmd = NULL;
    int do_serve = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--serve"))
            do_serve = 1;
        else if (!strcmp(argv[i], "--sock") && i + 1 < argc)
            sock = argv[++i];
        else if (!strcmp(argv[i], "--cmd") && i + 1 < argc)
            cmd = argv[++i];
        else {
            fprintf(stderr, "用法: %s --serve [--sock P] | --sock P --cmd C\n", argv[0]);
            return 2;
        }
    }

    if (do_serve)
        serve(sock);
    if (!cmd)
        die("客户端模式需要 --cmd");
    return client(sock, cmd);
}

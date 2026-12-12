/*
 * children.c - learn on the loop thread when a supervised child (a VMM) exits.
 *
 * SIGCHLD writes one byte to a self-pipe; the loop drains it and calls
 * waitpid(pid, WNOHANG) for each REGISTERED pid only, never waitpid(-1), so
 * the blocking helpers running on worker threads (hv_run) keep their own
 * children.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "hv.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_CHILDREN 2048

typedef struct { pid_t pid; HvChildFn fn; void *ud; } Child;

static Child g_children[MAX_CHILDREN];
static int g_pipe[2] = {-1, -1};
static KlEventCtx *g_ev;

static void on_sigchld(int sig)
{
    (void)sig;
    int saved = errno;
    char b = 1;
    ssize_t w = write(g_pipe[1], &b, 1);
    (void)w;
    errno = saved;
}

static void on_ready(KlSocketHandle fd, KlEventMask ready, void *ud)
{
    (void)ready;
    (void)ud;
    char buf[256];
    while (read(fd, buf, sizeof buf) > 0) {}
    for (int i = 0; i < MAX_CHILDREN; i++) {
        if (!g_children[i].pid) continue;
        int st = 0;
        pid_t r = waitpid(g_children[i].pid, &st, WNOHANG);
        if (r == g_children[i].pid || (r < 0 && errno == ECHILD)) {
            Child c = g_children[i];
            memset(&g_children[i], 0, sizeof g_children[i]);
            c.fn(c.pid, r < 0 ? -1 : st, c.ud);
        }
    }
}

int hv_children_init(KlEventCtx *ev)
{
    g_ev = ev;
    if (pipe(g_pipe) != 0) return -1;
    for (int i = 0; i < 2; i++) {
        hv_set_nonblock(g_pipe[i]);
        hv_set_cloexec(g_pipe[i]);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigchld;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    if (sigaction(SIGCHLD, &sa, NULL) != 0) return -1;
    return kl_watcher_add(ev, g_pipe[0], KL_EVENT_READ, on_ready, NULL);
}

int hv_children_watch(pid_t pid, HvChildFn fn, void *ud)
{
    for (int i = 0; i < MAX_CHILDREN; i++) {
        if (!g_children[i].pid) {
            g_children[i] = (Child){pid, fn, ud};
            /* It may already have exited before registration. */
            char b = 1;
            ssize_t w = write(g_pipe[1], &b, 1);
            (void)w;
            return 0;
        }
    }
    return -1;
}

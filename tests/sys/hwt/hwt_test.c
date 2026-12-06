/*
 * Copyright (c) 2026 Bojan Novković <bnovkov@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "hwt_test.h"

static char noop_cmdbuf[64] = {0};

int
hwt_open(void)
{
	int fd;

	fd = open("/dev/hwt", O_RDWR);
	ATF_REQUIRE_MSG(fd != -1, "failed to open /dev/hwt: %s", strerror(errno));
	return (fd);
}

int
hwt_cmd(int fd, u_long cmd)
{

	return (ioctl(fd, cmd, noop_cmdbuf));
}

static int
hwt_alloc(int fd, struct hwt_alloc *ha, const char *backend, int *ident)
{
	int unused;

	ha->bufsize = HWT_BUFSIZE;
	ha->backend_name = backend;
	ha->ident = ident != NULL ? ident : &unused;
	return (ioctl(fd, HWT_IOC_ALLOC, ha));
}

int
hwt_alloc_cpu(int fd, const char *backend, int cpu, int *ident)
{
	cpuset_t set;
	struct hwt_alloc ha;

	bzero(&ha, sizeof(ha));
	ha.mode = HWT_MODE_CPU;
	ha.cpu_map = &set;
	ha.cpusetsize = sizeof(set);
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);

	return (hwt_alloc(fd, &ha, backend, ident));
}

int
hwt_alloc_thread(int fd, const char *backend, pid_t pid, int *ident)
{
	struct hwt_alloc ha;

	bzero(&ha, sizeof(ha));
	ha.mode = HWT_MODE_THREAD;
	ha.pid = pid;

	return (hwt_alloc(fd, &ha, backend, ident));
}

int
hwt_node(int ident)
{
	char path[32];

	snprintf(path, sizeof(path), "/dev/hwt_%d_0", ident);
	return (open(path, O_RDWR));
}

/*
 * Stops tracing session 'ident' associated with child 'c'.
 */
void
hwt_stop_session(struct child *c, int ident)
{
	char path[32];
	int i;

	ATF_REQUIRE(child_kill(c));

	/* Wait for hwt(4) to terminate the session. */
	snprintf(path, sizeof(path), "/dev/hwt_%d_0", ident);
	for (i = 0; i < 1000 && access(path, F_OK) == 0; i++)
		usleep(10 * 1000);
	ATF_REQUIRE (access(path, F_OK) != 0);
}

/*
 * Start a child process that executes the callback function 'fn'
 * and waits indefinitely. Each spawned child gets a socket pair
 * that is used to synchronize and communicate with the parent.
 * Each socket gets a 10 second timeout to prevent test hangs.
 */
void
child_start(struct child *c, void (*fn)(int, void *), void *arg)
{
	struct timeval timeout = { .tv_sec = 10 };
	pid_t pid;
	int sockpair[2];

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockpair) == 0);
	pid = pdfork(&c->pdfd, PD_NOWAITPID);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (fn != NULL)
			fn(sockpair[1], arg);
		while (1)
			pause();
	}
	close(sockpair[1]);
	c->sockfd = sockpair[0];
	ATF_REQUIRE(setsockopt(c->sockfd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
	    sizeof(timeout)) == 0);
}

pid_t
child_pid(struct child *c)
{
	pid_t pid;

	return (pdgetpid(c->pdfd, &pid) == 0 ? pid : -1);
}

bool
child_read(struct child *c, void *buf, size_t len)
{

	return (read(c->sockfd, buf, len) == (ssize_t)len);
}

bool
child_kill(struct child *c)
{
	struct pollfd pfd = { .fd = c->pdfd, .events = POLLHUP };

	pdkill(c->pdfd, SIGKILL);

	if (poll(&pfd, 1, 10 * 1000) != 1)
		return (false);

	close(c->pdfd);
	close(c->sockfd);
	return (true);
}

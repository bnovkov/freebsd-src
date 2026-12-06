/*
 * Copyright (c) 2026 Bojan Novković <bnovkov@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Helper routines for the hwt(4) tests.
 */

#ifndef _HWT_TEST_H_
#define	_HWT_TEST_H_

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/ioctl.h>
#include <sys/hwt.h>

#include <err.h>
#include <stdbool.h>
#include <unistd.h>

#include <atf-c.h>

#include "hwt_mock.h"

#define	HWT_BUFSIZE		(4 * PAGE_SIZE)

#define	CHILD_REQUIRE(cond) do {					\
	if (!(cond)) {							\
		warn("%s:%d: %s", __FILE__, __LINE__, #cond);		\
		_exit(1);						\
	}								\
} while (0)

struct child {
	int	pdfd;
	int	sockfd;
};

int	 hwt_open(void);
int	 hwt_cmd(int fd, u_long cmd);
int	 hwt_alloc_cpu(int fd, const char *backend, int cpu, int *ident);
int	 hwt_alloc_thread(int fd, const char *backend, pid_t pid, int *ident);
void hwt_stop_session(struct child *c, int ident);
int	 hwt_node(int ident);

void  child_start(struct child *c, void (*fn)(int sockfd, void *arg),
    void *arg);
pid_t child_pid(struct child *c);
bool  child_read(struct child *c, void *buf, size_t len);
bool  child_kill(struct child *c);
#endif /* !_HWT_TEST_H_ */

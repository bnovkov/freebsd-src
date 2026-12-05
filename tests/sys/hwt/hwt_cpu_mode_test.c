/*
 * Copyright (c) 2026 Bojan Novković <bnovkov@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <atf-c.h>

#include "hwt_test.h"

/* Start a CPU mode session on CPU 0. */
static int
session_start(int fd, int *ident)
{
	int error, nfd;

	if (hwt_alloc_cpu(fd, HWT_MOCK_BACKEND, 0, ident) == -1)
		return (errno);
	nfd = hwt_node(*ident);
	error = hwt_cmd(nfd, HWT_IOC_START) == -1 ? errno : 0;
	close(nfd);
	return (error);
}

/*
 * Starts a CPU tracing session in the child process
 * and sends the session ID to the parent.
 */
static void
session_owner(int sock, void *arg __unused)
{
	int ident;
	ssize_t rv;

	rv = session_start(open("/dev/hwt", O_RDWR), &ident);
	CHILD_REQUIRE(rv == 0);

	rv = write(sock, &ident, sizeof(ident));
	CHILD_REQUIRE(rv == sizeof(ident));
}

/*
 * Only one CPU-mode session may run at a time.
 * HWT_IOC_ALLOC and HWT_IOC_START commands must
 * fail while a CPU-mode tracing session is active.
 */
ATF_TC_WITHOUT_HEAD(exclusive_sessions);
ATF_TC_BODY(exclusive_sessions, tc)
{
	int error, fd;
	struct child tracer;
	int ident_first, ident_second;

	fd = hwt_open();

	/* Start the first CPU-mode session. */
	child_start(&tracer, session_owner, NULL);
	ATF_REQUIRE_MSG(child_read(&tracer, &ident_first, sizeof(ident_first)),
	    "failed to start mock CPU-mode tracing session");

	/* Try to start a second one. */
	error = session_start(fd, &ident_second);
	ATF_CHECK_MSG(error == EBUSY,
	    "hwt(4) failed to reject an additional CPU mode session: %d.",
	    error);

	/* Close the first tracing session and retry. */
	hwt_stop_session(&tracer, ident_first);
	error = session_start(fd, &ident_first);
	ATF_CHECK_MSG(error == 0,
	   "failed to start CPU mode session after stopping the first one: %d.",
	   error);

	/* Try to open another session within the same process. */
	error = session_start(fd, &ident_second);
	ATF_CHECK_MSG(error == EBUSY,
	    "hwt(4) failed to reject an additional CPU mode session from the same owner: %d.",
	    error);
}

/*
 * A CPU-mode session and thread-mode sessions exclude each other,
 * and refused allocations leave the backend's accounting unchanged.
 */
ATF_TC_WITHOUT_HEAD(thread_and_cpu_sessions);
ATF_TC_BODY(thread_and_cpu_sessions, tc)
{
	struct child target, tracer;
	int error, fd, ident, refused;

	fd = hwt_open();
	child_start(&target, NULL, NULL);

	/* No thread-mode session while a CPU-mode session is active. */
	child_start(&tracer, session_owner, NULL);
	ATF_REQUIRE_MSG(child_read(&tracer, &ident, sizeof(ident)),
	    "failed to start mock CPU-mode tracing session");
	ATF_CHECK_ERRNO(EBUSY, hwt_alloc_thread(fd, HWT_MOCK_BACKEND,
	    child_pid(&target), NULL) == -1);
	error = session_start(fd, &refused);
	ATF_CHECK_MSG(error == EBUSY,
	    "hwt(4) failed to reject an additional CPU mode session: %d.",
	    error);
	hwt_stop_session(&tracer, ident);

	/*
	 * No CPU-mode session while a thread-mode session is active,
	 * whatever the refusals above did to the accounting.
	 */
	ATF_REQUIRE(hwt_alloc_thread(fd, HWT_MOCK_BACKEND,
	    child_pid(&target), NULL) == 0);
	error = session_start(fd, &refused);
	ATF_CHECK_MSG(error == EBUSY,
	    "hwt(4) failed to reject a CPU mode session next to a thread mode session: %d.",
	    error);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, exclusive_sessions);
	ATF_TP_ADD_TC(tp, thread_and_cpu_sessions);

	return (atf_no_error());
}

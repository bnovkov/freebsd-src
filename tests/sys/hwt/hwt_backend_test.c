/*
 * Copyright (c) 2026 Bojan Novković <bnovkov@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/linker.h>

#include <errno.h>

#include <atf-c.h>

#include "hwt_test.h"

/*
 * It must not be possible to unload backend modules
 * while tracing sessions are active.
 */

ATF_TC_WITHOUT_HEAD(unload_with_cpu_mode);
ATF_TC_BODY(unload_with_cpu_mode, tc)
{
	int fd;

	fd = hwt_open();
	ATF_REQUIRE(hwt_alloc_cpu(fd, HWT_MOCK_BACKEND, 0, NULL) == 0);
	ATF_CHECK_ERRNO(EBUSY,
	    kldunload(kldfind(HWT_MOCK_BACKEND ".ko")) == -1);
}

ATF_TC_WITHOUT_HEAD(unload_with_thread_mode);
ATF_TC_BODY(unload_with_thread_mode, tc)
{
	struct child target;
	int fd;

	fd = hwt_open();
	child_start(&target, NULL, NULL);
	ATF_REQUIRE(hwt_alloc_thread(fd, HWT_MOCK_BACKEND, child_pid(&target),
	    NULL) == 0);
	ATF_CHECK_ERRNO(EBUSY,
	    kldunload(kldfind(HWT_MOCK_BACKEND ".ko")) == -1);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, unload_with_cpu_mode);
	ATF_TP_ADD_TC(tp, unload_with_thread_mode);

	return (atf_no_error());
}

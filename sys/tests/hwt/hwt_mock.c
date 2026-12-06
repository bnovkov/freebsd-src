/*
 * Copyright (c) 2026 Bojan Novković <bnovkov@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Mock hwt(4) backend used to test the hwt(4) framework.
 * All backend operations are successful no-ops.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/hwt.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/module.h>
#include <sys/mutex.h>

#include <vm/vm.h>

#include <dev/hwt/hwt_context.h>
#include <dev/hwt/hwt_vm.h>
#include <dev/hwt/hwt_backend.h>
#include <dev/hwt/hwt_cpu.h>
#include <dev/hwt/hwt_thread.h>

#include <tests/hwt/hwt_mock.h>

static int
mock_init(struct hwt_context *ctx __unused)
{

	return (0);
}

static int
mock_deinit(struct hwt_context *ctx __unused)
{

	return (0);
}

static int
mock_configure(struct hwt_context *ctx __unused, int cpu_id __unused,
    int thread_id __unused)
{

	return (0);
}

static void
mock_enable(struct hwt_context *ctx __unused, int cpu_id __unused)
{
}

static void
mock_disable(struct hwt_context *ctx __unused, int cpu_id __unused)
{
}

static int
mock_read(struct hwt_vm *vm, int *ident, vm_offset_t *offset, uint64_t *data)
{

	*ident = vm->ctx->mode == HWT_MODE_CPU ? vm->cpu->cpu_id :
	    vm->thr->thread_id;
	*offset = 0;
	*data = 0;
	return (0);
}

static void
mock_stop(struct hwt_context *ctx __unused)
{
}

static int
mock_svc_buf(struct hwt_context *ctx __unused, void *data __unused,
    size_t data_size __unused, int data_version __unused)
{

	return (0);
}

static struct hwt_backend_ops mock_ops = {
	.hwt_backend_init = mock_init,
	.hwt_backend_deinit = mock_deinit,
	.hwt_backend_configure = mock_configure,
	.hwt_backend_enable = mock_enable,
	.hwt_backend_disable = mock_disable,
	.hwt_backend_read = mock_read,
	.hwt_backend_stop = mock_stop,
	.hwt_backend_svc_buf = mock_svc_buf,
};

static struct hwt_backend mock_backend = {
	.name = HWT_MOCK_BACKEND,
	.ops = &mock_ops,
	.kva_req = 1,
};

static int
mock_modevent(module_t mod __unused, int type, void *data __unused)
{

	switch (type) {
	case MOD_LOAD:
		return (hwt_backend_register(&mock_backend));
	case MOD_UNLOAD:
		return (hwt_backend_unregister(&mock_backend));
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t mock_mod = {
	"hwt_mock",
	mock_modevent,
	NULL
};

DECLARE_MODULE(hwt_mock, mock_mod, SI_SUB_DRIVERS, SI_ORDER_ANY);
MODULE_DEPEND(hwt_mock, hwt, 1, 1, 1);
MODULE_VERSION(hwt_mock, 1);

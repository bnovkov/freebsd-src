/*-
 * Copyright (c) 2025-2026. Bojan Novković  <bnovkov@freebsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/errno.h>
#include <sys/hwt.h>
#include <sys/hwt_record.h>
#include <sys/param.h>
#include <sys/tree.h>

#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <libxo/xo.h>
#include <amd64/pt/pt.h>
#include <libipt/intel-pt.h>

#include "hwt.h"
#include "hwt_pt.h"
#include "hwt_fmt.h"
#include "hwt_pt_fmt.h"

static struct pt_query_decoder *qry = NULL;

/*
 * A 'pt_insn_sync_forward' replacement that doesn't re-sync from the start of
 * the buffer. Finds the first PSB at or after 'offs'. If 'last' is set, find
 * the last one after the PSB at 'offs'.
 *
 * Stores the PSB's offset in '*newoff' and the IP from the associated PSB+
 * packet in '*ip', if any. Returns the value of 'pt_qry_sync_{set,forward}'.
 */
static int
pt_find_psb(struct pt_dec_ctx *dctx, struct pt_config *cfg, uint64_t offs,
    bool last, uint64_t *newoff, uint64_t *ip)
{
	struct pt_config *qcfg;
	uint64_t sip;
	int ret, status;

	/*
	 * libipt offers no way to reset a decoder's position,
	 * so we allocate fresh query decoder for each re-sync
	 * from an arbitrary offset.
	 * A re-sync with 'last' set resets the decoder using
	 * pt_qry_sync_set which will fail if there is no
	 * PSB packet at that offset.
	 */
	if (qry == NULL || !last) {
		if (qry != NULL)
			pt_qry_free_decoder(qry);
		qry = pt_qry_alloc_decoder(cfg);
		if (qry == NULL)
			return (-pte_nomem);
	}
	qcfg = __DECONST(struct pt_config *, pt_qry_get_config(qry));
	qcfg->begin = (uint8_t *)dctx->tracebuf + (last ? 0 : offs);
	qcfg->end = cfg->end;

	if (!last) {
		/*
		 * Look for the next PSB packet and
		 * update *newoff if we find one.
		 */
		ret = pt_qry_sync_forward(qry, ip);
		if (ret >= 0 && pt_qry_get_sync_offset(qry, newoff) >= 0)
			*newoff += offs;
		return (ret);
	}
	ret = pt_qry_sync_set(qry, NULL, offs);
	if (ret < 0) {
		/*
		 * We're not synchronized and we're trying
		 * to find 'last' PSB packet. Return an error
		 * and force the caller to resync and retry.
		 */
		return (ret);
	}
	/* Attempt to sync forward until we hit the end of the buffer. */
	ret = -pte_eos;
	while ((status = pt_qry_sync_forward(qry, &sip)) != -pte_eos) {
		if (status >= 0) {
			pt_qry_get_sync_offset(qry, newoff);
			*ip = sip;
			ret = status;
		}
	}

	return (ret);
}

static int
pt_decode_chunk_insn(struct trace_context *tc, struct pt_dec_ctx *dctx,
    uint64_t start, size_t len, uint64_t *processed)
{
	uint64_t offs;
	int ret, status;
	bool chunk_end_has_ip;
	struct pt_insn insn;
	struct pt_event event;
	struct pt_config *cfg;
	struct pt_insn_decoder *dec;
	uint64_t chunk_start, chunk_end, chunk_end_ip;

	*processed = 0;
	if (len == 0)
		return (0);

	dec = dctx->dec;
	cfg = __DECONST(struct pt_config *, pt_insn_get_config(dec));
	cfg->end = (uint8_t *)dctx->tracebuf + (start + len);

	chunk_start = start;
	if (start != dctx->resume_off ||
	    pt_insn_get_sync_offset(dec, &offs) < 0) {
		/* We are out of sync. Try to find the next PSB(+) packet. */
		ret = pt_find_psb(dctx, cfg, start, false, &chunk_start, NULL);
		if (ret < 0) {
			/*
			 * No PSB in this chunk yet, retry
			 * on a subsequent invocation.
			 */
			return (0);
		}
	}

	if (!tc->shutdown) {
		/*
		 * Since libipt can't resume decoding once it has reached the
		 * end of its buffer, we search for the last PSB(+) packet in
		 * the chunk and decode only up to that offset.
		 */
		ret = pt_find_psb(dctx, cfg, chunk_start, true, &chunk_end,
		    &chunk_end_ip);
		if (ret < 0) {
			*processed = chunk_start - start;
			dctx->resume_off = chunk_start;
			return (0);
		}
		chunk_end_has_ip = (ret & pts_ip_suppressed) == 0;
	} else {
		/*
		 * We're shutting down, so try to process
		 * everything until the end of the buffer.
		 */
		chunk_end = start + len;
		chunk_end_has_ip = false;
	}
	cfg->end = (uint8_t *)dctx->tracebuf + chunk_end;
	*processed = chunk_end - start;
	dctx->resume_off = chunk_end;

	ret = pt_insn_sync_set(dec, chunk_start);
	while (ret >= 0) {
		if ((ret & pts_event_pending) != 0) {
			ret = pt_insn_event(dec, &event, sizeof(event));
			if (ret >= 0) {
				pt_insn_get_offset(dec, &offs);
				pt_print_event(tc, dctx, &event, offs);
			}
		} else {
			status = ret;
			ret = pt_insn_next(dec, &insn, sizeof(insn));
			if (ret >= 0) {
				/*
				 * We've consumed the last trace packet from
				 * the buffer but libipt still hasn't decoded
				 * the whole basic block. If the next PSB+
				 * packet contains an IP, stop decoding when
				 * we reach it since the instruction needs
				 * an additional trace packet to be fully
				 * decoded.
				 */
				if ((status & pts_eos) != 0 &&
				    chunk_end_has_ip && insn.ip == chunk_end_ip)
					return (0);
				pt_insn_get_offset(dec, &offs);
				pt_print_insn(tc, dctx, &insn, offs);
			}
		}
		/* A decoding error occured - resync to the next PSB. */
		if (ret < 0 && ret != -pte_eos) {
			pt_insn_get_offset(dec, &offs);
			ret = pt_find_psb(dctx, cfg, offs, false, &offs, NULL);
			if (ret >= 0)
				ret = pt_insn_sync_set(dec, offs);
		}
	}
	if (ret != -pte_eos) {
		fprintf(stderr, "%s: error decoding next instruction: %s\n",
		    __func__, pt_strerror(ret));
		return (ret);
	}

	return (0);
}

static int
pt_decode_generic_init(struct trace_context *tc, struct pt_dec_ctx *dctx)
{
	char filename[MAXPATHLEN];

	if (tc->filename) {
		snprintf(filename, MAXPATHLEN, "%s%d", tc->filename,
		    dctx->id);
		dctx->out = fopen(filename, "w");
		if (dctx->out == NULL) {
			printf("Could not open %s\n", filename);
			return (ENXIO);
		}
		dctx->xop = xo_create_to_file(dctx->out, XO_STYLE_TEXT,
		    XOF_WARN);
	} else {
		dctx->out = stdout;
		dctx->xop = NULL;
	}

	return (0);
}

struct pt_decode_ops pt_decode_generic_ops = {
	.init = pt_decode_generic_init,
	.decode_chunk = pt_decode_chunk_insn
};

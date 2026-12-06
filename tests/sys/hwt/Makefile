TESTSDIR=	${TESTSBASE}/sys/hwt

CFLAGS+=       -I${SRCTOP}/sys/tests/hwt

ATF_TESTS_C = hwt_backend_test hwt_cpu_mode_test

.for t in ${ATF_TESTS_C}
SRCS.$t=		$t.c hwt_test.c
TEST_METADATA.$t+=	is_exclusive="true"
TEST_METADATA.$t+=	required_kmods="hwt hwt_mock"
TEST_METADATA.$t+=	required_user="root"
.endfor

.include <bsd.test.mk>

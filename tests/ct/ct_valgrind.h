/* Client requests of Valgrind's memcheck, used by the constant-time tests (tests/ct).
   Outside Valgrind they do nothing. */
#ifndef CT_VALGRIND_H
#define CT_VALGRIND_H

#include <stddef.h>

/* Without the Valgrind headers (a machine that only runs dudect) the requests do nothing, and
   ct_on_valgrind says 0: tools/run_timecop and timecop then refuse to call that a check. */
#if defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#define CT_HAVE_VALGRIND 1
#endif
#endif

#ifdef CT_HAVE_VALGRIND
/* The bytes are secret: memcheck treats them as undefined, so a branch or a memory index that
   depends on them is reported (TIMECOP). */
static inline void ct_secret(void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }

/* The bytes are public (a ciphertext, a tag, a signature, a verdict): defined again. */
static inline void ct_public(void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }

static inline int ct_on_valgrind(void) { return (int)RUNNING_ON_VALGRIND; }
#else
static inline void ct_secret(void *p, size_t n) { (void)p; (void)n; }
static inline void ct_public(void *p, size_t n) { (void)p; (void)n; }
static inline int ct_on_valgrind(void) { return 0; }
#endif

#endif

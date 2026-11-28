#ifndef AURA_STAGE1_HOST_H
#define AURA_STAGE1_HOST_H

#include <stdint.h>

typedef uint32_t Word;
extern Word *arena;

/* Timeouts may unwind only calls into the closed, allocation-free Core0 image.
 * Host I/O and codec RPCs execute outside this interval. */
void enter_core(void);
Word leave_core(Word result);
#define CORE_WORD(expr) (enter_core(), leave_core((expr)))
#define CORE_VOID(expr) (enter_core(), (expr), (void)leave_core(0))

/* Private adapter ABI. Names are compiled into the compiler, never supplied by CJ1.
 * Return zero on success or the Core0 driver verdict 3 (Rejected) or 4 (Unknown).
 * The codec never supplies a native function pointer or an operation to execute. */
int rpc(const char *name, unsigned argc, const Word *args, unsigned nret, Word *results);
int failure(const char *code);
int cache_probe(int *hit);
int cache_store(void);

int stage1_frontend(void);
int stage1_semantic(void);
int stage1_oir(void);
int stage1_mir(void);
int stage1_backend(void);

#endif

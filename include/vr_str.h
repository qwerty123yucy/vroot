#ifndef VR_STR_H
#define VR_STR_H

#include "vr_types.h"

void  *memset(void *s, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
void  *memmove(void *dst, const void *src, size_t n);
int    memcmp(const void *s1, const void *s2, size_t n);

size_t vr_strlen(const char *s);
size_t vr_strnlen(const char *s, size_t max);
int    vr_strcmp(const char *a, const char *b);
int    vr_strncmp(const char *a, const char *b, size_t n);
char  *vr_strchr(const char *s, int c);
char  *vr_strrchr(const char *s, int c);
size_t vr_strlcpy(char *dst, const char *src, size_t sz);
int    vr_snprintf(char *buf, size_t sz, const char *fmt, ...);
int    vr_vsnprintf(char *buf, size_t sz, const char *fmt, va_list ap);
void   vr_dprintf(int fd, const char *fmt, ...);

long   vr_parse_long(const char *s, int base, const char **endp);
uint64_t vr_hash_bytes(const void *p, size_t len);

/* Spinlock & icache utilities */
typedef struct { volatile uint32_t locked; } vr_spinlock_t;

static inline void vr_spin_lock(vr_spinlock_t *lk) {
    while (__atomic_exchange_n(&lk->locked, 1u, __ATOMIC_ACQUIRE) != 0u) {
        while (__atomic_load_n(&lk->locked, __ATOMIC_RELAXED) != 0u)
            __asm__ volatile("yield" ::: "memory");
    }
}

static inline void vr_spin_unlock(vr_spinlock_t *lk) {
    __atomic_store_n(&lk->locked, 0u, __ATOMIC_RELEASE);
}

void vr_flush_icache(uintptr_t start, uintptr_t end);
int  vr_write_self_mem(uintptr_t addr, const void *src, size_t len);

#endif /* VR_STR_H */

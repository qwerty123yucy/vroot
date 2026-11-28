#include "vroot.h"

void *memset(void *s, int c, size_t n) {
    uint8_t *p = (uint8_t *)s;
    uint8_t v = (uint8_t)c;
    while (n && ((uintptr_t)p & 7)) {
        *p++ = v;
        n--;
    }
    if (n >= 8) {
        uint64_t w = v;
        w |= w << 8;
        w |= w << 16;
        w |= w << 32;
        uint64_t *pw = (uint64_t *)p;
        while (n >= 8) {
            *pw++ = w;
            n -= 8;
        }
        p = (uint8_t *)pw;
    }
    while (n--)
        *p++ = v;
    return s;
}

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if ((((uintptr_t)d | (uintptr_t)s) & 7) == 0) {
        uint64_t *dw = (uint64_t *)d;
        const uint64_t *sw = (const uint64_t *)s;
        while (n >= 8) {
            *dw++ = *sw++;
            n -= 8;
        }
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw;
    }
    while (n--)
        *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0)
        return dst;
    if (d < s)
        return memcpy(dst, src, n);
    d += n;
    s += n;
    while (n--)
        *--d = *--s;
    return dst;
}

int memcmp(const void *s1, const void *s2, size_t n) {
    const uint8_t *a = (const uint8_t *)s1;
    const uint8_t *b = (const uint8_t *)s2;
    while (n--) {
        if (*a != *b)
            return (int)*a - (int)*b;
        a++;
        b++;
    }
    return 0;
}

size_t vr_strlen(const char *s) {
    const char *p = s;
    while (*p)
        p++;
    return (size_t)(p - s);
}

size_t vr_strnlen(const char *s, size_t max) {
    size_t n = 0;
    while (n < max && s[n])
        n++;
    return n;
}

int vr_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int vr_strncmp(const char *a, const char *b, size_t n) {
    while (n && *a && *a == *b) {
        a++;
        b++;
        n--;
    }
    return n == 0 ? 0 : (int)(uint8_t)*a - (int)(uint8_t)*b;
}

char *vr_strchr(const char *s, int c) {
    char ch = (char)c;
    for (; *s; s++) {
        if (*s == ch)
            return (char *)s;
    }
    return ch == '\0' ? (char *)s : NULL;
}

char *vr_strrchr(const char *s, int c) {
    const char *last = NULL;
    char ch = (char)c;
    for (; *s; s++) {
        if (*s == ch)
            last = s;
    }
    return ch == '\0' ? (char *)s : (char *)last;
}

size_t vr_strlcpy(char *dst, const char *src, size_t sz) {
    size_t slen = vr_strlen(src);
    if (sz > 0) {
        size_t copy = slen >= sz ? sz - 1 : slen;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return slen;
}

long vr_parse_long(const char *s, int base, const char **endp) {
    long sign = 1;
    unsigned long val = 0;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    if (base == 0) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16;
            s += 2;
        } else if (s[0] == '0') {
            base = 8;
            s++;
        } else {
            base = 10;
        }
    }
    for (;; s++) {
        int d = -1;
        if (*s >= '0' && *s <= '9')
            d = *s - '0';
        else if (*s >= 'a' && *s <= 'f')
            d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F')
            d = *s - 'A' + 10;
        if (d < 0 || d >= base)
            break;
        val = val * (unsigned long)base + (unsigned long)d;
    }
    if (endp)
        *endp = s;
    return sign * (long)val;
}

uint64_t vr_hash_bytes(const void *p, size_t len) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= b[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void put_ch(char *buf, size_t sz, size_t *pos, char c) {
    if (*pos + 1 < sz)
        buf[*pos] = c;
    (*pos)++;
}

static void put_uint(char *buf, size_t sz, size_t *pos, uint64_t v,
                     unsigned base, int width, char pad, bool upper) {
    char tmp[32];
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    } else {
        while (v > 0) {
            tmp[n++] = digits[v % base];
            v /= base;
        }
    }
    while (width > n) {
        put_ch(buf, sz, pos, pad);
        width--;
    }
    while (n > 0)
        put_ch(buf, sz, pos, tmp[--n]);
}

int vr_vsnprintf(char *buf, size_t sz, const char *fmt, va_list ap) {
    size_t pos = 0;
    for (; *fmt; fmt++) {
        if (*fmt != '%') {
            put_ch(buf, sz, &pos, *fmt);
            continue;
        }
        fmt++;
        char pad = ' ';
        if (*fmt == '0') {
            pad = '0';
            fmt++;
        }
        int width = 0;
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt - '0');
            fmt++;
        }
        int is_long = 0;
        while (*fmt == 'l' || *fmt == 'z') {
            is_long++;
            fmt++;
        }
        switch (*fmt) {
        case '%':
            put_ch(buf, sz, &pos, '%');
            break;
        case 'c':
            put_ch(buf, sz, &pos, (char)va_arg(ap, int));
            break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s)
                s = "(null)";
            int slen = (int)vr_strlen(s);
            while (width > slen) {
                put_ch(buf, sz, &pos, ' ');
                width--;
            }
            for (; *s; s++)
                put_ch(buf, sz, &pos, *s);
            break;
        }
        case 'd':
        case 'i': {
            int64_t v = is_long ? va_arg(ap, int64_t) : (int64_t)va_arg(ap, int);
            uint64_t uv;
            if (v < 0) {
                put_ch(buf, sz, &pos, '-');
                if (width > 0)
                    width--;
                uv = (uint64_t)(-(v + 1)) + 1ULL;
            } else {
                uv = (uint64_t)v;
            }
            put_uint(buf, sz, &pos, uv, 10, width, pad, false);
            break;
        }
        case 'u': {
            uint64_t uv = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
            put_uint(buf, sz, &pos, uv, 10, width, pad, false);
            break;
        }
        case 'x':
        case 'X': {
            uint64_t uv = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
            put_uint(buf, sz, &pos, uv, 16, width, pad, *fmt == 'X');
            break;
        }
        case 'p': {
            uintptr_t p = (uintptr_t)va_arg(ap, void *);
            put_ch(buf, sz, &pos, '0');
            put_ch(buf, sz, &pos, 'x');
            put_uint(buf, sz, &pos, (uint64_t)p, 16, 0, '0', false);
            break;
        }
        default:
            put_ch(buf, sz, &pos, *fmt);
            break;
        }
    }
    if (sz > 0)
        buf[pos < sz ? pos : sz - 1] = '\0';
    return (int)pos;
}

int vr_snprintf(char *buf, size_t sz, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vr_vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    return r;
}

void vr_dprintf(int fd, const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vr_vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
    sys_write(fd, buf, len);
}

/* AArch64 architectural cache maintenance (CTR_EL0 DminLine / IminLine) */
void vr_flush_icache(uintptr_t start, uintptr_t end) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uintptr_t dline = 4UL << ((ctr >> 16) & 0xf);
    uintptr_t iline = 4UL << (ctr & 0xf);

    for (uintptr_t p = start & ~(dline - 1); p < end; p += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");

    for (uintptr_t p = start & ~(iline - 1); p < end; p += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

int vr_write_self_mem(uintptr_t addr, const void *src, size_t len) {
    long fd = sys_openat(AT_FDCWD, "/proc/self/mem", O_RDWR | O_CLOEXEC, 0);
    if (fd < 0)
        return (int)fd;
    ssize_t w = sys_pwrite64((int)fd, src, len, (off_t)addr);
    sys_close((int)fd);
    if (w != (ssize_t)len)
        return w < 0 ? (int)w : -EIO;
    return 0;
}

static struct vr_arena   g_arena_pool[32];
static volatile uint32_t g_arena_inuse = 0;

struct vr_arena *vr_arena_acquire(void) {
    for (;;) {
        uint32_t cur = __atomic_load_n(&g_arena_inuse, __ATOMIC_RELAXED);
        uint32_t free_bits = ~cur;
        if (free_bits == 0)
            break;
        int bit = __builtin_ctz(free_bits);
        uint32_t next = cur | (1U << bit);
        if (__atomic_compare_exchange_n(&g_arena_inuse, &cur, next, true,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            g_arena_pool[bit].slot_idx = bit;
            return &g_arena_pool[bit];
        }
    }
    struct vr_arena *m = (struct vr_arena *)sys_mmap(
        NULL, sizeof(struct vr_arena), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
        return NULL;
    m->slot_idx = -1;
    return m;
}

void vr_arena_release(struct vr_arena *a) {
    if (!a)
        return;
    int bit = a->slot_idx;
    if (bit >= 0 && bit < 32) {
        __atomic_fetch_and(&g_arena_inuse, ~(1U << bit), __ATOMIC_RELEASE);
    } else {
        sys_munmap(a, sizeof(struct vr_arena));
    }
}

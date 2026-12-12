// The freestanding Rust target supplies memory intrinsics but no C strings.
#include <string.h>
#include <math.h>

size_t strlen(const char *s) {
    const char *p = s;
    while (*p) ++p;
    return p - s;
}
int strncmp(const char *a, const char *b, size_t n) {
    while (n && *a && *a == *b) { ++a; ++b; --n; }
    return n ? (unsigned char)*a - (unsigned char)*b : 0;
}
int strcmp(const char *a, const char *b) { return strncmp(a, b, (size_t)-1); }
void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = s;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == (unsigned char)c) return (void *)(p + i);
    return NULL;
}
char *strchr(const char *s, int c) {
    do { if (*s == (char)c) return (char *)s; } while (*s++);
    return NULL;
}
char *strrchr(const char *s, int c) {
    char *last = NULL;
    do { if (*s == (char)c) last = (char *)s; } while (*s++);
    return last;
}
size_t strspn(const char *s, const char *set) {
    size_t n = 0;
    while (s[n] && strchr(set, s[n])) ++n;
    return n;
}
size_t strcspn(const char *s, const char *set) {
    size_t n = 0;
    while (s[n] && !strchr(set, s[n])) ++n;
    return n;
}
double fabs(double value) { return __builtin_fabs(value); }

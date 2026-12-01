/* SPDX-License-Identifier: GPL-2.0-only */
/* flash_read(): the IOFlashStorageDevice entry's properties as text, on iOS.
 * Read only: registry getters, no user client is opened. */
#include "flash_check.h"

typedef const void *CFTypeRef;
extern void *IOServiceMatching(const char *);
extern unsigned IOServiceGetMatchingService(unsigned, void *);
extern int IORegistryEntryCreateCFProperties(unsigned, CFTypeRef *, void *, unsigned);
extern int IOObjectRelease(unsigned);
extern long CFDictionaryGetCount(CFTypeRef);
extern void CFDictionaryGetKeysAndValues(CFTypeRef, const void **, const void **);
extern long CFArrayGetCount(CFTypeRef);
extern CFTypeRef CFArrayGetValueAtIndex(CFTypeRef, long);
extern unsigned long CFGetTypeID(CFTypeRef), CFStringGetTypeID(void), CFNumberGetTypeID(void),
    CFBooleanGetTypeID(void), CFDataGetTypeID(void), CFArrayGetTypeID(void), CFDictionaryGetTypeID(void);
extern unsigned char CFStringGetCString(CFTypeRef, char *, long, unsigned);
extern unsigned char CFNumberGetValue(CFTypeRef, long, void *);
extern unsigned char CFBooleanGetValue(CFTypeRef);
extern long CFDataGetLength(CFTypeRef);
extern const unsigned char *CFDataGetBytePtr(CFTypeRef);
extern void CFRelease(CFTypeRef);
extern void *malloc(unsigned long);
extern void free(void *);
extern int snprintf(char *, unsigned long, const char *, ...);

#define UTF8 0x08000100U
#define NUMBER_SINT64 4

struct text {
    char *out;
    unsigned long size, at;
    int full;
};

static void add(struct text *t, const char *prefix, const char *key, const char *value)
{
    int n = snprintf(t->out + t->at, t->size - t->at, "%s%s=%s\n", prefix, key, value);
    if (n < 0 || (unsigned long)n >= t->size - t->at) {
        t->full = 1;
        t->out[t->at] = 0;
    } else
        t->at += (unsigned long)n;
}

/* value as text: numbers in decimal, booleans, printable data up to its
 * first NUL (when only NULs follow), other data in hex; 0 for other types */
static int value_text(CFTypeRef v, char *s, unsigned long size)
{
    unsigned long t = CFGetTypeID(v);
    if (t == CFNumberGetTypeID()) {
        long long n = 0;
        if (!CFNumberGetValue(v, NUMBER_SINT64, &n))
            return 0;
        snprintf(s, size, "%lld", n);
    } else if (t == CFBooleanGetTypeID())
        snprintf(s, size, "%s", CFBooleanGetValue(v) ? "true" : "false");
    else if (t == CFStringGetTypeID()) {
        if (!CFStringGetCString(v, s, (long)size, UTF8))
            return 0;
    } else if (t == CFDataGetTypeID()) {
        long len = CFDataGetLength(v), end = 0, i;
        const unsigned char *p = CFDataGetBytePtr(v);
        int text = len > 0;
        while (end < len && p[end])
            end++;
        for (i = 0; text && i < len; i++)
            if (i < end ? p[i] < 32 || p[i] > 126 : p[i] != 0)
                text = 0;
        if (text && end > 0 && (unsigned long)end < size)
            snprintf(s, size, "%.*s", (int)end, (const char *)p);
        else {
            unsigned long at = 0;
            s[0] = 0;
            for (i = 0; i < len && at + 3 < size; i++)
                at += (unsigned long)snprintf(s + at, size - at, "%02x", p[i]);
        }
    } else
        return 0;
    return 1;
}

static void dictionary(struct text *t, CFTypeRef dict, const char *prefix, int depth);

static void entry(struct text *t, const char *prefix, const char *key, CFTypeRef v, int depth)
{
    char s[256], sub[160];
    if (CFGetTypeID(v) == CFArrayGetTypeID()) {
        long n = CFArrayGetCount(v);
        char count_key[112];
        snprintf(count_key, sizeof(count_key), "%s.count", key);
        snprintf(s, sizeof(s), "%ld", n);
        add(t, prefix, count_key, s);
        for (long i = 0; i < n && depth < 2; i++) {
            CFTypeRef e = CFArrayGetValueAtIndex(v, i);
            snprintf(sub, sizeof(sub), "%s%s[%ld].", prefix, key, i);
            if (CFGetTypeID(e) == CFDictionaryGetTypeID())
                dictionary(t, e, sub, depth + 1);
        }
        return;
    }
    if (value_text(v, s, sizeof(s)))
        add(t, prefix, key, s);
}

static void dictionary(struct text *t, CFTypeRef dict, const char *prefix, int depth)
{
    long n = CFDictionaryGetCount(dict);
    const void **keys = malloc(sizeof(void *) * (unsigned long)(n ? n : 1));
    const void **values = malloc(sizeof(void *) * (unsigned long)(n ? n : 1));
    if (!keys || !values) {
        t->full = 1;
        free(keys);
        free(values);
        return;
    }
    CFDictionaryGetKeysAndValues(dict, keys, values);
    for (long i = 0; i < n; i++) {
        char key[96];
        if (!CFStringGetCString(keys[i], key, sizeof(key), UTF8))
            continue;
        entry(t, prefix, key, values[i], depth);
    }
    free(keys);
    free(values);
}

int flash_read(char *out, unsigned long size)
{
    struct text t = {out, size, 0, 0};
    CFTypeRef props = 0;
    unsigned service;
    if (!size)
        return -1;
    out[0] = 0;
    service = IOServiceGetMatchingService(0, IOServiceMatching("IOFlashStorageDevice"));
    if (!service)
        return -1;
    if (IORegistryEntryCreateCFProperties(service, &props, 0, 0) || !props) {
        IOObjectRelease(service);
        return -1;
    }
    dictionary(&t, props, "", 0);
    CFRelease(props);
    IOObjectRelease(service);
    return t.full ? -1 : 0;
}

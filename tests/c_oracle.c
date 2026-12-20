/* Hex-framed C reference process producing recursive toml-test-style JSON. */
#define _POSIX_C_SOURCE 200809L
#include "toml.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *data; size_t len, cap; } Buffer;

static int reserve(Buffer *b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) return 0;
    size_t cap = (b->len + extra + 1) * 2 + 64;
    char *data = (char *)realloc(b->data, cap);
    if (!data) return -1;
    b->data = data; b->cap = cap; return 0;
}
static void bytes(Buffer *b, const void *data, size_t len) {
    if (reserve(b, len)) abort();
    memcpy(b->data + b->len, data, len); b->len += len; b->data[b->len] = 0;
}
static void text(Buffer *b, const char *s) { bytes(b, s, strlen(s)); }
static void format(Buffer *b, const char *fmt, ...) {
    va_list ap, copy;
    va_start(ap, fmt); va_copy(copy, ap);
    int n = vsnprintf(NULL, 0, fmt, copy); va_end(copy);
    if (n < 0 || reserve(b, (size_t)n)) abort();
    vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap); va_end(ap); b->len += (size_t)n;
}
static void escaped(Buffer *b, const char *s) {
    for (; *s; ++s) switch (*s) {
        case '\b': text(b, "\\b"); break; case '\t': text(b, "\\t"); break;
        case '\n': text(b, "\\n"); break; case '\f': text(b, "\\f"); break;
        case '\r': text(b, "\\r"); break; case '"': text(b, "\\\""); break;
        case '\\': text(b, "\\\\"); break; default: bytes(b, s, 1);
    }
}
static void table(Buffer *b, const toml_table_t *tab);
static void array(Buffer *b, const toml_array_t *arr);

static void raw(Buffer *b, const char *src) {
    char *sval = NULL; int64_t ival; int bval; double dval; toml_timestamp_t ts; char dbuf[100];
    if (0 == toml_rtos(src, &sval)) {
        text(b, "{\"type\":\"string\",\"value\":\""); escaped(b, sval); text(b, "\"}"); free(sval);
    } else if (0 == toml_rtoi(src, &ival)) {
        format(b, "{\"type\":\"integer\",\"value\":\"%" PRId64 "\"}", ival);
    } else if (0 == toml_rtob(src, &bval)) {
        format(b, "{\"type\":\"bool\",\"value\":\"%s\"}", bval ? "true" : "false");
    } else if (0 == toml_rtod_ex(src, &dval, dbuf, sizeof(dbuf))) {
        format(b, "{\"type\":\"float\",\"value\":\"%s\"}", dbuf);
    } else if (0 == toml_rtots(src, &ts)) {
        char ms[16] = "";
        if (ts.millisec) snprintf(ms, sizeof(ms), ".%03d", *ts.millisec);
        if (ts.year && ts.hour) {
            format(b, "{\"type\":\"%s\",\"value\":\"%04d-%02d-%02dT%02d:%02d:%02d%s%s\"}",
                ts.z ? "datetime" : "datetime-local", *ts.year, *ts.month, *ts.day,
                *ts.hour, *ts.minute, *ts.second, ms, ts.z ? ts.z : "");
        } else if (ts.year) {
            format(b, "{\"type\":\"date-local\",\"value\":\"%04d-%02d-%02d\"}", *ts.year, *ts.month, *ts.day);
        } else if (ts.hour) {
            format(b, "{\"type\":\"time-local\",\"value\":\"%02d:%02d:%02d%s\"}", *ts.hour, *ts.minute, *ts.second, ms);
        }
    } else text(b, "null");
}
static void table(Buffer *b, const toml_table_t *tab) {
    int i; const char *key;
    text(b, "{");
    for (i = 0; (key = toml_key_in(tab, i)); ++i) {
        const char *value = toml_raw_in(tab, key);
        toml_array_t *arr = toml_array_in(tab, key);
        toml_table_t *sub = toml_table_in(tab, key);
        if (i) text(b, ",");
        text(b, "\""); escaped(b, key); text(b, "\":");
        if (value) raw(b, value); else if (arr) array(b, arr); else if (sub) table(b, sub); else abort();
    }
    text(b, "}");
}
static void array(Buffer *b, const toml_array_t *arr) {
    int i, n = toml_array_nelem(arr); text(b, "[");
    for (i = 0; i < n; ++i) {
        const char *value = toml_raw_at(arr, i);
        toml_array_t *subarr = toml_array_at(arr, i);
        toml_table_t *tab = toml_table_at(arr, i);
        if (i) text(b, ",");
        if (value) raw(b, value); else if (subarr) array(b, subarr); else if (tab) table(b, tab); else text(b, "null");
    }
    text(b, "]");
}

static int hex_digit(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static unsigned char *decode(char *line, size_t *length) {
    size_t digits = strlen(line), i; unsigned char *out;
    if (!strcmp(line, "-")) digits = 0;
    if (digits % 2) return NULL;
    *length = digits / 2; out = (unsigned char *)malloc(*length + 1); if (!out) return NULL;
    for (i = 0; i < *length; ++i) {
        int hi = hex_digit(line[i * 2]), lo = hex_digit(line[i * 2 + 1]);
        if (hi < 0 || lo < 0) { free(out); return NULL; }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    out[*length] = 0; return out;
}
static void print_hex(const Buffer *b) {
    static const char digits[] = "0123456789abcdef"; size_t i;
    if (!b->len) { putchar('-'); return; }
    for (i = 0; i < b->len; ++i) {
        unsigned char c = (unsigned char)b->data[i]; putchar(digits[c >> 4]); putchar(digits[c & 15]);
    }
}
int main(void) {
    char *line = NULL; size_t cap = 0; ssize_t got;
    setvbuf(stdout, NULL, _IOLBF, 0);
    while ((got = getline(&line, &cap, stdin)) >= 0) {
        size_t length; unsigned char *input; char errbuf[256]; toml_table_t *root;
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) line[--got] = 0;
        input = decode(line, &length); if (!input) { free(line); return 2; }
        root = toml_parse((char *)input, errbuf, sizeof(errbuf));
        if (!root) {
            int line_number = 0; sscanf(errbuf, "line %d:", &line_number); printf("E %d\n", line_number);
        } else {
            Buffer b = {0}; table(&b, root); printf("O "); print_hex(&b); putchar('\n'); free(b.data); toml_free(root);
        }
        free(input);
    }
    free(line); return ferror(stdin) ? 3 : 0;
}

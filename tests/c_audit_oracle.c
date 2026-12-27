/* Hex-framed C audit oracle exposing full parse tree, metadata, errors,
 * file parsing, scalar conversions, and UTF-8/UCS helpers. */
#define _POSIX_C_SOURCE 200809L
#include "toml.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buffer;

static int reserve(Buffer *b, size_t extra) {
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return 0;
    }
    size_t cap = b->cap ? b->cap * 2 : 256;
    while (cap < need) {
        cap = cap * 2 + 64;
    }
    char *data = (char *)realloc(b->data, cap);
    if (!data) {
        return -1;
    }
    b->data = data;
    b->cap = cap;
    return 0;
}

static void push_bytes(Buffer *b, const void *data, size_t len) {
    if (reserve(b, len)) {
        abort();
    }
    if (len) {
        memcpy(b->data + b->len, data, len);
    }
    b->len += len;
    b->data[b->len] = '\0';
}

static void push_str(Buffer *b, const char *s) {
    push_bytes(b, s, strlen(s));
}

static void push_char(Buffer *b, char c) {
    push_bytes(b, &c, 1);
}

static void push_int(Buffer *b, int v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%d", v);
    if (n < 0) {
        abort();
    }
    push_bytes(b, tmp, (size_t)n);
}

static void push_i64(Buffer *b, int64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRId64, v);
    if (n < 0) {
        abort();
    }
    push_bytes(b, tmp, (size_t)n);
}

static void push_u64_hex(Buffer *b, uint64_t v) {
    char tmp[24];
    int n = snprintf(tmp, sizeof(tmp), "%016" PRIx64, v);
    if (n < 0) {
        abort();
    }
    push_bytes(b, tmp, (size_t)n);
}

static void push_hex_bytes(Buffer *b, const unsigned char *data, size_t len) {
    static const char digits[] = "0123456789abcdef";
    if (len == 0) {
        push_char(b, '-');
        return;
    }
    if (reserve(b, len * 2)) {
        abort();
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = data[i];
        b->data[b->len++] = digits[c >> 4];
        b->data[b->len++] = digits[c & 15];
    }
    b->data[b->len] = '\0';
}

static void push_hex_cstr(Buffer *b, const char *s) {
    if (!s) {
        push_str(b, "none");
        return;
    }
    push_hex_bytes(b, (const unsigned char *)s, strlen(s));
}

static uint64_t double_bits(double d) {
    uint64_t bits = 0;
    memcpy(&bits, &d, sizeof(bits));
    return bits;
}

static void push_timestamp_val(Buffer *b, const toml_timestamp_t *ts) {
    push_str(b, "TS(y=");
    if (ts->year) push_int(b, *ts->year); else push_str(b, "none");
    push_str(b, ",m=");
    if (ts->month) push_int(b, *ts->month); else push_str(b, "none");
    push_str(b, ",d=");
    if (ts->day) push_int(b, *ts->day); else push_str(b, "none");
    push_str(b, ",H=");
    if (ts->hour) push_int(b, *ts->hour); else push_str(b, "none");
    push_str(b, ",M=");
    if (ts->minute) push_int(b, *ts->minute); else push_str(b, "none");
    push_str(b, ",S=");
    if (ts->second) push_int(b, *ts->second); else push_str(b, "none");
    push_str(b, ",ms=");
    if (ts->millisec) push_int(b, *ts->millisec); else push_str(b, "none");
    push_str(b, ",z=");
    push_hex_cstr(b, ts->z);
    push_char(b, ')');
}

static void push_scalar_results(Buffer *b, const char *raw) {
    char *sval = NULL;
    int bval = 0;
    int64_t ival = 0;
    double dval = 0.0;
    double dxval = 0.0;
    char dbuf[100];
    toml_timestamp_t ts;

    push_str(b, "raw=");
    push_hex_cstr(b, raw);

    push_str(b, ",s=");
    if (0 == toml_rtos(raw, &sval)) {
        push_hex_cstr(b, sval);
        free(sval);
    } else {
        push_str(b, "none");
    }

    push_str(b, ",b=");
    if (0 == toml_rtob(raw, &bval)) {
        push_int(b, bval ? 1 : 0);
    } else {
        push_str(b, "none");
    }

    push_str(b, ",i=");
    if (0 == toml_rtoi(raw, &ival)) {
        push_i64(b, ival);
    } else {
        push_str(b, "none");
    }

    push_str(b, ",d=");
    if (0 == toml_rtod(raw, &dval)) {
        push_u64_hex(b, double_bits(dval));
    } else {
        push_str(b, "none");
    }

    push_str(b, ",dx=");
    if (0 == toml_rtod_ex(raw, &dxval, dbuf, (int)sizeof(dbuf))) {
        push_u64_hex(b, double_bits(dxval));
        push_char(b, ':');
        push_hex_cstr(b, dbuf);
    } else {
        push_str(b, "none");
    }

    push_str(b, ",ts=");
    if (0 == toml_rtots(raw, &ts)) {
        push_timestamp_val(b, &ts);
    } else {
        push_str(b, "none");
    }
}

static void push_datum_in(Buffer *b, const toml_table_t *tab, const char *key) {
    toml_datum_t ds = toml_string_in(tab, key);
    toml_datum_t db = toml_bool_in(tab, key);
    toml_datum_t di = toml_int_in(tab, key);
    toml_datum_t dd = toml_double_in(tab, key);
    toml_datum_t dt = toml_timestamp_in(tab, key);

    push_str(b, "V(raw=");
    push_hex_cstr(b, toml_raw_in(tab, key));

    push_str(b, ",s=");
    if (ds.ok) {
        push_hex_cstr(b, ds.u.s);
        free(ds.u.s);
    } else {
        push_str(b, "none");
    }

    push_str(b, ",b=");
    if (db.ok) push_int(b, db.u.b ? 1 : 0); else push_str(b, "none");

    push_str(b, ",i=");
    if (di.ok) push_i64(b, di.u.i); else push_str(b, "none");

    push_str(b, ",d=");
    if (dd.ok) push_u64_hex(b, double_bits(dd.u.d)); else push_str(b, "none");

    push_str(b, ",dx=");
    {
        double dxval = 0.0;
        char dbuf[100];
        if (0 == toml_rtod_ex(toml_raw_in(tab, key), &dxval, dbuf, (int)sizeof(dbuf))) {
            push_u64_hex(b, double_bits(dxval));
            push_char(b, ':');
            push_hex_cstr(b, dbuf);
        } else {
            push_str(b, "none");
        }
    }

    push_str(b, ",ts=");
    if (dt.ok) {
        push_timestamp_val(b, dt.u.ts);
        free(dt.u.ts);
    } else {
        push_str(b, "none");
    }

    push_char(b, ')');
}

static void push_datum_at(Buffer *b, const toml_array_t *arr, int idx) {
    toml_datum_t ds = toml_string_at(arr, idx);
    toml_datum_t db = toml_bool_at(arr, idx);
    toml_datum_t di = toml_int_at(arr, idx);
    toml_datum_t dd = toml_double_at(arr, idx);
    toml_datum_t dt = toml_timestamp_at(arr, idx);

    push_str(b, "V(raw=");
    push_hex_cstr(b, toml_raw_at(arr, idx));

    push_str(b, ",s=");
    if (ds.ok) {
        push_hex_cstr(b, ds.u.s);
        free(ds.u.s);
    } else {
        push_str(b, "none");
    }

    push_str(b, ",b=");
    if (db.ok) push_int(b, db.u.b ? 1 : 0); else push_str(b, "none");

    push_str(b, ",i=");
    if (di.ok) push_i64(b, di.u.i); else push_str(b, "none");

    push_str(b, ",d=");
    if (dd.ok) push_u64_hex(b, double_bits(dd.u.d)); else push_str(b, "none");

    push_str(b, ",dx=");
    {
        double dxval = 0.0;
        char dbuf[100];
        if (0 == toml_rtod_ex(toml_raw_at(arr, idx), &dxval, dbuf, (int)sizeof(dbuf))) {
            push_u64_hex(b, double_bits(dxval));
            push_char(b, ':');
            push_hex_cstr(b, dbuf);
        } else {
            push_str(b, "none");
        }
    }

    push_str(b, ",ts=");
    if (dt.ok) {
        push_timestamp_val(b, dt.u.ts);
        free(dt.u.ts);
    } else {
        push_str(b, "none");
    }

    push_char(b, ')');
}

static void dump_table(Buffer *b, const toml_table_t *tab);
static void dump_array(Buffer *b, const toml_array_t *arr);

static void dump_table(Buffer *b, const toml_table_t *tab) {
    const char *key;
    push_str(b, "T(key=");
    push_hex_cstr(b, toml_table_key(tab));
    push_str(b, ",nk=");
    push_int(b, toml_table_nkval(tab));
    push_str(b, ",na=");
    push_int(b, toml_table_narr(tab));
    push_str(b, ",nt=");
    push_int(b, toml_table_ntab(tab));
    push_str(b, ",em=");
    push_int(b, toml_key_exists(tab, "__audit_missing_key_sentinel__"));
    push_str(b, ",entries=[");
    for (int i = 0; (key = toml_key_in(tab, i)) != NULL; ++i) {
        if (i) push_char(b, ';');
        push_str(b, "K(k=");
        push_hex_cstr(b, key);
        push_str(b, ",ex=");
        push_int(b, toml_key_exists(tab, key));
        push_char(b, ',');
        const char *raw = toml_raw_in(tab, key);
        toml_array_t *arr = toml_array_in(tab, key);
        toml_table_t *sub = toml_table_in(tab, key);
        if (raw) {
            push_str(b, "v=");
            push_datum_in(b, tab, key);
        } else if (arr) {
            push_str(b, "a=");
            dump_array(b, arr);
        } else if (sub) {
            push_str(b, "t=");
            dump_table(b, sub);
        } else {
            abort();
        }
        push_char(b, ')');
    }
    push_str(b, "])");
}

static void dump_array(Buffer *b, const toml_array_t *arr) {
    int n = toml_array_nelem(arr);
    push_str(b, "A(key=");
    push_hex_cstr(b, toml_array_key(arr));
    push_str(b, ",kind=");
    push_int(b, (int)(unsigned char)toml_array_kind(arr));
    push_str(b, ",type=");
    push_int(b, (int)(unsigned char)toml_array_type(arr));
    push_str(b, ",n=");
    push_int(b, n);
    push_str(b, ",items=[");
    for (int i = 0; i < n; ++i) {
        if (i) push_char(b, ';');
        const char *raw = toml_raw_at(arr, i);
        toml_array_t *subarr = toml_array_at(arr, i);
        toml_table_t *tab = toml_table_at(arr, i);
        if (raw) {
            push_datum_at(b, arr, i);
        } else if (subarr) {
            dump_array(b, subarr);
        } else if (tab) {
            dump_table(b, tab);
        } else {
            push_char(b, 'N');
        }
    }
    push_str(b, "])");
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *decode_hex(const char *s, size_t *length) {
    size_t digits = strlen(s);
    if (digits == 1 && s[0] == '-') {
        digits = 0;
    }
    if (digits % 2 != 0) {
        return NULL;
    }
    *length = digits / 2;
    unsigned char *out = (unsigned char *)malloc(*length + 1);
    if (!out) {
        return NULL;
    }
    for (size_t i = 0; i < *length; ++i) {
        int hi = hex_digit(s[i * 2]);
        int lo = hex_digit(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    out[*length] = 0;
    return out;
}

static void print_hex_buf(const Buffer *b) {
    static const char digits[] = "0123456789abcdef";
    if (!b->len) {
        putchar('-');
        return;
    }
    for (size_t i = 0; i < b->len; ++i) {
        unsigned char c = (unsigned char)b->data[i];
        putchar(digits[c >> 4]);
        putchar(digits[c & 15]);
    }
}

static void print_parse_result(toml_table_t *root, const char *errbuf) {
    if (!root) {
        int line_number = 0;
        sscanf(errbuf, "line %d:", &line_number);
        Buffer eb = {0};
        push_hex_cstr(&eb, errbuf);
        printf("E %d ", line_number);
        fwrite(eb.data, 1, eb.len, stdout);
        putchar('\n');
        free(eb.data);
    } else {
        Buffer b = {0};
        dump_table(&b, root);
        printf("O ");
        print_hex_buf(&b);
        putchar('\n');
        free(b.data);
        toml_free(root);
    }
}

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    setvbuf(stdout, NULL, _IOLBF, 0);
    while ((got = getline(&line, &cap, stdin)) >= 0) {
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) {
            line[--got] = '\0';
        }
        if (got < 2 || line[1] != ' ') {
            free(line);
            return 2;
        }
        char cmd = line[0];
        const char *arg = line + 2;
        if (cmd == 'P') {
            size_t len = 0;
            unsigned char *input = decode_hex(arg, &len);
            if (!input) { free(line); return 2; }
            char errbuf[512];
            memset(errbuf, 0, sizeof(errbuf));
            toml_table_t *root = toml_parse((char *)input, errbuf, (int)sizeof(errbuf));
            print_parse_result(root, errbuf);
            free(input);
        } else if (cmd == 'F') {
            size_t len = 0;
            unsigned char *input = decode_hex(arg, &len);
            if (!input) { free(line); return 2; }
            FILE *fp = tmpfile();
            if (!fp) { free(input); free(line); return 4; }
            if (len > 0 && fwrite(input, 1, len, fp) != len) {
                fclose(fp); free(input); free(line); return 4;
            }
            fflush(fp);
            rewind(fp);
            char errbuf[512];
            memset(errbuf, 0, sizeof(errbuf));
            toml_table_t *root = toml_parse_file(fp, errbuf, (int)sizeof(errbuf));
            fclose(fp);
            print_parse_result(root, errbuf);
            free(input);
        } else if (cmd == 'S') {
            size_t len = 0;
            unsigned char *input = decode_hex(arg, &len);
            if (!input) { free(line); return 2; }
            Buffer b = {0};
            push_scalar_results(&b, (const char *)input);
            printf("S ");
            print_hex_buf(&b);
            putchar('\n');
            free(b.data);
            free(input);
        } else if (cmd == 'U') {
            size_t len = 0;
            unsigned char *input = decode_hex(arg, &len);
            if (!input) { free(line); return 2; }
            int64_t code = 0;
            int n = toml_utf8_to_ucs((const char *)input, (int)len, &code);
            if (n < 0) {
                puts("ERR");
            } else {
                printf("OK %d %" PRId64 "\n", n, code);
            }
            free(input);
        } else if (cmd == 'C') {
            char *endp = NULL;
            long long code = strtoll(arg, &endp, 10);
            if (!arg[0] || !endp || *endp != '\0') {
                free(line);
                return 2;
            }
            char out[6];
            memset(out, 0, sizeof(out));
            int n = toml_ucs_to_utf8((int64_t)code, out);
            if (n < 0) {
                puts("ERR");
            } else {
                Buffer b = {0};
                push_hex_bytes(&b, (const unsigned char *)out, (size_t)n);
                printf("OK ");
                fwrite(b.data, 1, b.len, stdout);
                putchar('\n');
                free(b.data);
            }
        } else {
            free(line);
            return 2;
        }
    }
    free(line);
    return ferror(stdin) ? 3 : 0;
}

#define _POSIX_C_SOURCE 200809L
#include "toml.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile uint64_t checksum;
static double now_seconds(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static unsigned char *read_input(const char *path, size_t *length) {
    FILE *file = fopen(path, "rb"); unsigned char *input;
    if (!file) return NULL;
    if (fseek(file, 0, SEEK_END)) return NULL;
    *length = ftell(file);
    if (fseek(file, 0, SEEK_SET)) return NULL;
    input = malloc(*length + 1);
    if (!input) return NULL;
    if (fread(input, 1, *length, file) != *length) return NULL;
    input[*length] = 0;
    fclose(file);
    return input;
}
static void convert_raw(const char *raw) {
    char *s = NULL, buf[100]; int64_t i; int b; double d; toml_timestamp_t ts; uint64_t bits;
    if (0 == toml_rtos(raw, &s)) { checksum += strlen(s); free(s); }
    else if (0 == toml_rtoi(raw, &i)) checksum += (uint64_t)i;
    else if (0 == toml_rtob(raw, &b)) checksum += (unsigned)b;
    else if (0 == toml_rtod_ex(raw, &d, buf, sizeof(buf))) { memcpy(&bits, &d, sizeof(bits)); checksum += bits; }
    else if (0 == toml_rtots(raw, &ts)) {
        if (ts.year) checksum += *ts.year + *ts.month + *ts.day;
        if (ts.hour) checksum += *ts.hour + *ts.minute + *ts.second;
        if (ts.millisec) checksum += *ts.millisec;
    }
}
static void convert_table(const toml_table_t *tab);
static void convert_array(const toml_array_t *arr) {
    int i, n = toml_array_nelem(arr);
    for (i = 0; i < n; ++i) {
        const char *raw = toml_raw_at(arr, i); toml_array_t *sub = toml_array_at(arr, i); toml_table_t *tab = toml_table_at(arr, i);
        if (raw) convert_raw(raw); else if (sub) convert_array(sub); else if (tab) convert_table(tab);
    }
}
static void convert_table(const toml_table_t *tab) {
    int i; const char *key;
    for (i = 0; (key = toml_key_in(tab, i)); ++i) {
        const char *raw = toml_raw_in(tab, key); toml_array_t *arr = toml_array_in(tab, key); toml_table_t *sub = toml_table_in(tab, key);
        if (raw) convert_raw(raw); else if (arr) convert_array(arr); else if (sub) convert_table(sub);
    }
}
static void run(const char *name, char *input, size_t iterations, size_t samples, int convert) {
    size_t sample;
    for (sample = 0; sample < samples; ++sample) {
        size_t i; double start = now_seconds(); checksum = 0;
        for (i = 0; i < iterations; ++i) {
            toml_table_t *root = toml_parse(input, NULL, 0); if (!root) abort();
            checksum += toml_table_nkval(root) + toml_table_narr(root) + toml_table_ntab(root);
            if (convert) convert_table(root);
            toml_free(root);
        }
        printf("c,%s,%.9f,%zu,%" PRIu64 "\n", name, now_seconds() - start, iterations, checksum);
    }
}
int main(int argc, char **argv) {
    size_t length, iterations, samples; unsigned char *input;
    if (argc != 4) return 2;
    iterations = strtoull(argv[2], NULL, 10);
    samples = strtoull(argv[3], NULL, 10);
    input = read_input(argv[1], &length); if (!input || !iterations || !samples) return 3;
    run("parse", (char *)input, iterations, samples, 0); run("convert", (char *)input, iterations, samples, 1);
    free(input); return 0;
}

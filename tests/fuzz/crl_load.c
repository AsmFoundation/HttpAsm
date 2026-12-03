/*
 * crl_load.c - fuzzes trust.asm's CRL file loader (M3 step 7d): httpasm_crl_store_load on a file holding the input,
 * against what the store's own adders make of the same octets - the loader's DER and PEM takes (cl_take), its room
 * (cl_build's httpasm_crl_store_room for what it counted) and its records. The input is the file. For every input
 * it requires:
 *   - the file's first octet a SEQUENCE's (0x30): one DER CRL, the whole file - the load fails (-1, no store) exactly
 *     when httpasm_crl_read refuses the octets; else a store of that CRL alone (its record's DER the file), or of
 *     none with skipped 1 when the store's add refuses it (-1, -3: as httpasm_crl_store_add answers in a store of
 *     its own);
 *   - any other file: a PEM text, whose load fails (-1) exactly when httpasm_crl_store_add_pem (into a store with
 *     room to spare) finds a malformed block; else the loader's store holds the CRLs add_pem added, in its order,
 *     each record's DER the same, and skipped the same count - other blocks passed over by both;
 *   - the store whole: its room holding every CRL counted (never -2: the loader sizes it from its own counts), its
 *     records walked by httpasm_crl_store_record to their end;
 *   - each tier the same (the loader's reading decodes PEM by the tiers' base64 paths).
 * The file lives in a directory of the fuzzer's own under /tmp, written afresh for each input.
 */
#include "fuzz.h"

#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static char path[64];
static uint8_t reference_room[32 * FUZZ_MAX];          /* 2 MiB: room to spare for any 64 KiB text */

/* LLVMFuzzerInitialize: the fuzzer's own directory under /tmp (the input's file in it). */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    char dir[48];
    snprintf(dir, sizeof dir, "/tmp/httpasm-crl-load-%d", (int)getpid());
    FUZZ_CHECK(mkdir(dir, 0700) == 0 || errno == EEXIST, "the directory: %d", errno);
    snprintf(path, sizeof path, "%s/input", dir);
    return 0;
}

/* write_file: the input as the file's whole content. */
static void write_file(const uint8_t *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    FUZZ_CHECK(f != NULL, "open %s: %d", path, errno);
    FUZZ_CHECK(size == 0 || fwrite(data, 1, size, f) == size, "write");
    FUZZ_CHECK(fclose(f) == 0, "close");
}

/* same_records: the loader's store and the reference's hold the same CRLs, in order, octet for octet. */
static void same_records(const httpasm_crl_store *loaded, const httpasm_crl_store *reference)
{
    FUZZ_CHECK(loaded->count == reference->count, "%u CRLs loaded, %u added", loaded->count, reference->count);
    FUZZ_CHECK(loaded->skipped == reference->skipped, "%u skipped by the loader, %u by add", loaded->skipped,
               reference->skipped);
    for (uint32_t i = 0; i < loaded->count; i++) {
        const httpasm_crl_record *a = httpasm_crl_store_record(loaded, i), *b = httpasm_crl_store_record(reference, i);
        FUZZ_CHECK(a != NULL && b != NULL, "record %u missing", i);
        FUZZ_CHECK(a->der_length == b->der_length && memcmp(a->der, b->der, a->der_length) == 0, "record %u differs", i);
    }
    FUZZ_CHECK(httpasm_crl_store_record(loaded, loaded->count) == NULL, "a record past the count");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    write_file(data, size);
    const char *paths[1] = { path };
    httpasm_crl_store *stores[FUZZ_TIERS];
    int errors[FUZZ_TIERS];
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        errors[t] = 99;
        stores[t] = httpasm_crl_store_load(paths, 1, &errors[t]);
        FUZZ_CHECK((stores[t] == NULL) == (errors[t] != 0), "store %p with error %d", (void *)stores[t], errors[t]);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);

    /* the reference: the store's own adders over the same octets, in a room with every margin */
    const uint8_t *in = fuzz_place(data, size);
    httpasm_crl_store reference;
    FUZZ_CHECK(httpasm_crl_store_init(&reference, reference_room, sizeof reference_room) == 0, "the reference's room");
    int want_error = 0;
    if (size > 0 && in[0] == 0x30) {
        httpasm_crl crl;
        if (httpasm_crl_read(&crl, in, size) != 0) {
            want_error = -1;                        /* a named DER file that is no CRL */
        } else {
            int added = httpasm_crl_store_add(&reference, in, size);
            FUZZ_CHECK(added == 1 || added == -1 || added == -3, "the reference's add %d", added);
            if (added < 0)
                reference.skipped++;
        }
    } else {
        int64_t added = httpasm_crl_store_add_pem(&reference, in, size);
        FUZZ_CHECK(added != -2, "the reference's room ran out");
        if (added == -1)
            want_error = -1;                        /* a malformed block: the named file fails */
    }

    FUZZ_CHECK(errors[0] == want_error, "the load answered %d, the adders %d", errors[0], want_error);
    if (want_error == 0)
        same_records(stores[0], &reference);
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(errors[t] == errors[0], "tier %zu answered %d", t, errors[t]);
        if (stores[t] != NULL)
            same_records(stores[t], stores[0]);
    }
    for (size_t t = 0; t < FUZZ_TIERS; t++)
        httpasm_crl_store_free(stores[t]);
    return 0;
}

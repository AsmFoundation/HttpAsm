/*
 * streamed.h - (M5's client, C5) what every fuzzer that reads streamed answers asks at the end of one: the trailer fields behind it
 * (httpasm_upstream_trailers), whose records and texts lie where the version keeps them - an HTTP/1.1 connection's input, a block of an HTTP/2 or
 * HTTP/3 stream's - for that one call. Shared by pinned.c, h2_reads.c and h3_client.c.
 */
#ifndef HTTPASM_FUZZ_STREAMED_H
#define HTTPASM_FUZZ_STREAMED_H

#include "fuzz.h"

/* take_trailers: on_body's question, whatever its status: none but with status 1, none without records, each record a trailer's; and every octet of every field read, so that AddressSanitizer judges
 * where it lies.
 *   stream  the stream head() gave.
 *   status  the status on_body was called with.
 *   fields  where the records' address goes (valid until on_body returns); may be NULL.
 * Returns how many there are. */
static uint32_t take_trailers(const httpasm_upstream_stream *stream, int status, const httpasm_field **fields)
{
    uint32_t count = 0xFFFFFFFF;
    const httpasm_field *f = httpasm_upstream_trailers(stream, &count);
    FUZZ_CHECK((f != NULL) == (count != 0), "%u trailers at %p", count, (const void *)f);
    FUZZ_CHECK(status == 1 || count == 0, "%u trailers told with status %d", count, status);
    volatile uint8_t sum = 0;
    for (uint32_t i = 0; i < count; i++) {
        FUZZ_CHECK(f[i].flags & HTTPASM_FIELD_FLAG_TRAILER, "trailer %u is not flagged as one", i);
        FUZZ_CHECK(f[i].name_length > 0, "trailer %u has no name", i);
        for (uint32_t k = 0; k < f[i].name_length; k++)
            sum = (uint8_t)(sum + f[i].name[k]);
        for (uint32_t k = 0; k < f[i].value_length; k++)
            sum = (uint8_t)(sum + f[i].value[k]);
    }
    if (fields != NULL)
        *fields = f;
    return count;
}

#endif

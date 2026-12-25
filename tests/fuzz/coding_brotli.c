/*
 * coding_brotli.c - differential fuzzing of the content coding br undone piece by piece
 * (httpasm_decoder_*, M5's client, C5) against Brotli 1.1.0, compiled in from its pinned release archive
 * (tests/tools.sh; never part of HttpAsm).
 *
 * The input: a configuration octet, then the octets (so the inputs of tests/fuzz/brotli.c serve here as well).
 * Its low nibble picks the reference encoder's quality for the round trip (0 to 11; more as 11; 10 and 11
 * only for inputs under 4 KiB, which they compress slowly), bits 4-5 its window (10, 16, 22 or 24 bits),
 * bits 6-7 its mode (generic, text, font; 3 generic). Every input requires:
 *   - the octets read as a br body: the same end as the reference's streaming decoder (coding_compare):
 *     whole, cut short or broken, a window too large told apart; and the same content before it, but that
 *     the reference keeps back what it had not handed on when it met a fault;
 *   - the octets compressed by the reference come back as they were (one input in sixteen, by its hash: the
 *     encoder takes far longer than all the decoding);
 *   - of every run what coding.h requires: the same at each CPU tier and however it is cut.
 */
#include "coding.h"

#include <brotli/decode.h>
#include <brotli/encode.h>

/* brotli_end: a coding_reference, the Brotli library's streaming decoder. It asks for more input as soon as it has used all there is,
 * also when the room is full and content waits: then it has more to give, and so its answer is told as HttpAsm tells it. */
static coding_end brotli_end(const uint8_t *in, size_t n, uint8_t *out, int gzip)
{
    (void)gzip;
    BrotliDecoderState *s = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    FUZZ_CHECK(s != NULL, "BrotliDecoderCreateInstance failed");
    size_t in_left = n, out_left = FUZZ_OUT_MAX, total = 0;
    BrotliDecoderResult r = BrotliDecoderDecompressStream(s, &in_left, &in, &out_left, &out, &total);
    BrotliDecoderErrorCode error = BrotliDecoderGetErrorCode(s);
    if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT && out_left == 0 && BrotliDecoderHasMoreOutput(s))
        r = BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT;
    BrotliDecoderDestroyInstance(s);
    coding_end end = { HTTPASM_DECODER_INPUT, total, 0, 0 };
    if (r == BROTLI_DECODER_RESULT_SUCCESS) {
        end.answer = HTTPASM_DECODER_DONE;
        end.used = n - in_left;
    } else if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
        end.answer = HTTPASM_DECODER_OUTPUT;
    } else if (r == BROTLI_DECODER_RESULT_ERROR) {
        end.answer = error == BROTLI_DECODER_ERROR_FORMAT_WINDOW_BITS ? -HTTPASM_ERROR_CODING_WINDOW : -HTTPASM_ERROR_CODING_DATA;
    }
    return end;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    static const int windows[4] = { 10, 16, 22, 24 };
    static const BrotliEncoderMode modes[4] = { BROTLI_MODE_GENERIC, BROTLI_MODE_TEXT, BROTLI_MODE_FONT, BROTLI_MODE_GENERIC };
    uint8_t config = data[0];
    const uint8_t *octets = data + 1, *content;
    size_t n = size - 1;
    uint64_t hash = fuzz_hash(data, size);
    int quality = (config & 15) > 11 ? 11 : config & 15;
    if (quality > 9 && n >= 4096)
        quality = 9;

    /* the octets as a body */
    coding_compare(HTTPASM_CODING_BR, octets, n, hash, brotli_end, 0, 1, NULL);

    /* the octets compressed, and back */
    if ((hash >> 20) % 16 != 0)
        return 0;
    static uint8_t body[2 * FUZZ_MAX + 1024];
    size_t length = sizeof body;
    FUZZ_CHECK(BrotliEncoderCompress(quality, windows[config >> 4 & 3], modes[config >> 6], n, octets, &length, body) == BROTLI_TRUE, "BrotliEncoderCompress failed");
    coding_end ours = coding_check(HTTPASM_CODING_BR, body, length, hash, &content);
    FUZZ_CHECK(ours.answer == HTTPASM_DECODER_DONE && ours.length == n && ours.used == length && memcmp(content, octets, n) == 0,
               "Brotli's quality %d: %d after %zu of %zu octets, %zu of %zu used", quality, ours.answer, ours.length, n, ours.used, length);
    return 0;
}

#ifndef RECORDS_H
#define RECORDS_H

#include <stddef.h>
#include <stdint.h>

/* One record is exactly 24 bytes: tag[4], length (LE int32), count (LE int32), payload[12]. */
enum { TAG_BYTES = 4, PAYLOAD_BYTES = 12, RECORD_BYTES = 24 };

typedef enum { RECORD_OK, RECORD_BAD_LENGTH, RECORD_BAD_COUNT } record_status;

/* Points into the caller's 24 bytes. Nothing is copied or allocated. Only the first
 * `length` bytes of `payload` have meaning, and the payload has no terminator. */
typedef struct {
    const unsigned char *tag;
    const unsigned char *payload;
    uint32_t length; /* 0..12 */
    uint32_t count;  /* 1..INT32_MAX */
} record_view;

/* Checks every field before `out` is written. On failure `out` is left untouched. */
record_status record_decode(const unsigned char bytes[static RECORD_BYTES], record_view *out);

/* Writes 2 * n digits and a terminator. Returns 0 if `size` is too small, and writes nothing then. */
size_t record_hex(const unsigned char *from, size_t n, char *to, size_t size);

const char *record_reason(record_status status);

#endif

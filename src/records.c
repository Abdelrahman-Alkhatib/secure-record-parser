#include "records.h"

#include <limits.h>

_Static_assert(CHAR_BIT == 8, "This file format requires 8-bit bytes");
_Static_assert(TAG_BYTES + 4 + 4 + PAYLOAD_BYTES == RECORD_BYTES, "The fields must fill the record");

static uint32_t read_le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

record_status record_decode(const unsigned char bytes[static RECORD_BYTES], record_view *out)
{
    /* Unsigned on purpose: a negative length or count becomes a value above the limit and is refused. */
    const uint32_t length = read_le32(bytes + TAG_BYTES);
    const uint32_t count = read_le32(bytes + TAG_BYTES + 4);

    if (length > PAYLOAD_BYTES)
        return RECORD_BAD_LENGTH;
    if (count == 0 || count > INT32_MAX)
        return RECORD_BAD_COUNT;

    *out = (record_view){.tag = bytes, .payload = bytes + TAG_BYTES + 8, .length = length, .count = count};
    return RECORD_OK;
}

size_t record_hex(const unsigned char *from, size_t n, char *to, size_t size)
{
    static const char digits[] = "0123456789ABCDEF";

    if (size == 0 || n > (size - 1) / 2)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        to[2 * i] = digits[from[i] >> 4];
        to[2 * i + 1] = digits[from[i] & 15];
    }
    to[2 * n] = '\0';
    return 2 * n + 1;
}

const char *record_reason(record_status status)
{
    switch (status) {
    case RECORD_OK: return "valid";
    case RECORD_BAD_LENGTH: return "payload length is not 0..12";
    case RECORD_BAD_COUNT: return "count is not a positive signed 32-bit value";
    }
    return "unknown";
}

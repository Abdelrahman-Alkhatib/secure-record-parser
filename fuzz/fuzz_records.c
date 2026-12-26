/* libFuzzer target. Beyond looking for crashes, it checks promises the parser makes for every possible input. */
#include "../src/records.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define PROMISE(x) do { if (!(x)) abort(); } while (0)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    for (; size >= RECORD_BYTES; data += RECORD_BYTES, size -= RECORD_BYTES) {
        /* An exact-size heap copy, so AddressSanitizer notices a read of even one byte too many. */
        unsigned char *bytes = malloc(RECORD_BYTES);
        PROMISE(bytes != NULL);
        memcpy(bytes, data, RECORD_BYTES);

        record_view untouched = {.length = 77, .count = 77}, r = untouched;
        char hex[2 * PAYLOAD_BYTES + 1];
        int32_t length, count;
        length = (int32_t)((uint32_t)bytes[4] | (uint32_t)bytes[5] << 8 | (uint32_t)bytes[6] << 16 | (uint32_t)bytes[7] << 24);
        count = (int32_t)((uint32_t)bytes[8] | (uint32_t)bytes[9] << 8 | (uint32_t)bytes[10] << 16 | (uint32_t)bytes[11] << 24);
        const record_status status = record_decode(bytes, &r);

        PROMISE((status == RECORD_OK) == (length >= 0 && length <= 12 && count >= 1));
        if (status == RECORD_OK) {
            PROMISE(r.length == (uint32_t)length && r.count == (uint32_t)count);
            PROMISE(r.tag == bytes && r.payload + PAYLOAD_BYTES == bytes + RECORD_BYTES);
            PROMISE(record_hex(r.payload, r.length, hex, sizeof hex) == 2 * r.length + 1 && strlen(hex) == 2 * r.length);
            PROMISE(record_hex(r.payload, PAYLOAD_BYTES, hex, sizeof hex - 1) == 0);
        } else {
            PROMISE(memcmp(&r, &untouched, sizeof r) == 0);
        }
        free(bytes);
    }
    return 0;
}

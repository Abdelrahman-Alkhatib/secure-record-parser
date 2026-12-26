/* secure_records [--json] [--all] FILE
 *   FILE     a record file, or - for standard input
 *   --json   one JSON object per line
 *   --all    report a bad record and go on with the next one, instead of stopping
 * Exit status: 0 every record was valid, 1 something was wrong with the data, 2 wrong use or an input/output failure. */
#include "records.h"

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

enum { EXIT_GOOD = 0, EXIT_DATA = 1, EXIT_USE = 2 };

typedef struct {
    uint64_t good, bad;
    bool json, all;
} run;

static bool show(const record_view *r, const run *state, uint64_t offset)
{
    char tag[2 * TAG_BYTES + 1], payload[2 * PAYLOAD_BYTES + 1];

    if (!record_hex(r->tag, TAG_BYTES, tag, sizeof tag) || !record_hex(r->payload, r->length, payload, sizeof payload))
        return false;
    if (state->json)
        return printf("{\"offset\":%" PRIu64 ",\"tag\":\"%s\",\"length\":%" PRIu32 ",\"count\":%" PRIu32 ",\"payload\":\"%s\"}\n", offset, tag, r->length, r->count, payload) > 0;
    return printf("tag=%s length=%" PRIu32 " count=%" PRIu32 " payload=%s\n", tag, r->length, r->count, payload) > 0;
}

static int process(FILE *input, run *state)
{
    unsigned char bytes[RECORD_BYTES];

    for (uint64_t offset = 0;; offset += RECORD_BYTES) {
        const size_t n = fread(bytes, 1, sizeof bytes, input);
        record_view record;

        if (ferror(input)) {
            fputs("Input read error.\n", stderr);
            return EXIT_USE;
        }
        if (n == 0)
            break;
        if (n != sizeof bytes) {
            fprintf(stderr, "Byte %" PRIu64 ": incomplete record (%zu of %d bytes).\n", offset, n, RECORD_BYTES);
            state->bad++;
            break;
        }
        const record_status status = record_decode(bytes, &record);
        if (status != RECORD_OK) {
            fprintf(stderr, "Byte %" PRIu64 ": %s.\n", offset, record_reason(status));
            state->bad++;
            if (!state->all)
                break;
            continue;
        }
        if (!show(&record, state, offset)) {
            fputs("Output error.\n", stderr);
            return EXIT_USE;
        }
        state->good++;
    }
    return state->bad ? EXIT_DATA : EXIT_GOOD;
}

int main(int argc, char **argv)
{
    run state = {0};
    const char *path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0)
            state.json = true;
        else if (strcmp(argv[i], "--all") == 0)
            state.all = true;
        else if (path == NULL && (argv[i][0] != '-' || argv[i][1] == '\0'))
            path = argv[i];
        else
            path = NULL, i = argc; /* unknown option or a second file */
    }
    if (path == NULL) {
        fputs("Usage: secure_records [--json] [--all] FILE\n", stderr);
        return EXIT_USE;
    }

    const bool from_stdin = strcmp(path, "-") == 0;
    FILE *input = from_stdin ? freopen(NULL, "rb", stdin) : fopen(path, "rb");
    if (input == NULL) {
        fprintf(stderr, "Cannot open input: %s\n", strerror(errno));
        return EXIT_USE;
    }
    int status = process(input, &state);
    if (!from_stdin && fclose(input) == EOF) {
        fputs("Cannot close input.\n", stderr);
        status = EXIT_USE;
    }
    if (fflush(stdout) == EOF) {
        fputs("Cannot flush output.\n", stderr);
        status = EXIT_USE;
    }
    if (state.all)
        fprintf(stderr, "%" PRIu64 " valid, %" PRIu64 " refused.\n", state.good, state.bad);
    return status;
}

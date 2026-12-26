#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
_Static_assert(CHAR_BIT == 8, "This file format requires 8-bit bytes");
enum { TAG_BYTES = 4, PAYLOAD_BYTES = 12, RECORD_BYTES = 24 };
static uint32_t read_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static int print_hex(const unsigned char *p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (printf("%02X", (unsigned)p[i]) < 0)
            return -1;
    }
    return 0;
}
static int print_record(const unsigned char *record) {
    uint32_t length = read_le32(record + 4);
    uint32_t count = read_le32(record + 8);
    if (length > PAYLOAD_BYTES) {
        fputs("Invalid payload length (expected 0..12).\n", stderr);
        return -1;
    }
    if (count == 0 || count > INT32_MAX) {
        fputs("Invalid count (expected a positive signed 32-bit value).\n",
              stderr);
        return -1;
    }
    if (printf("tag=") < 0 || print_hex(record, TAG_BYTES) < 0 ||
        printf(" length=%lu count=%lu payload=", (unsigned long)length,
               (unsigned long)count) < 0 ||
        print_hex(record + 12, length) < 0 || putchar('\n') == EOF) {
        fputs("Output error.\n", stderr);
        return -1;
    }
    return 0;
}
static int process_file(FILE *input) {
    unsigned char record[RECORD_BYTES];
    for (;;) {
        size_t n = fread(record, 1, sizeof record, input);
        if (ferror(input)) {
            fputs("Input read error.\n", stderr);
            return EXIT_FAILURE;
        }
        if (n == 0)
            return EXIT_SUCCESS;
        if (n != sizeof record) {
            fprintf(stderr, "Incomplete record (%zu of %zu bytes).\n", n,
                    sizeof record);
            return EXIT_FAILURE;
        }
        if (print_record(record) != 0)
            return EXIT_FAILURE;
    }
}
int main(int argc, char **argv) {
    if (argc != 2) {
        fputs("Usage: secure_records FILE\n", stderr);
        return EXIT_FAILURE;
    }
    FILE *input = fopen(argv[1], "rb");
    if (input == NULL) {
        perror("Cannot open input");
        return EXIT_FAILURE;
    }
    int status = process_file(input);
    if (fclose(input) == EOF) {
        perror("Cannot close input");
        status = EXIT_FAILURE;
    }
    if (fflush(stdout) == EOF) {
        perror("Cannot flush output");
        status = EXIT_FAILURE;
    }
    return status;
}

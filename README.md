# Secure C record parser

A security review and redesign of a C program with memory safety flaws, resulting in a hardened parser that validates every field before use.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-secure-record-parser.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-secure-record-parser.html)

![Terminal. Twelve test groups pass for the checked and the hardened program, then a damaged file is read with 3 records accepted and 3 refused.](docs/parser-v2.webp)

*Three damaged places are reported by byte, and the good records around them are kept.*

## Problem statement

The original program trusted every value in its input file. A malformed or hostile file could trigger a division by zero, an out-of-bounds write or a double free.

## Objectives

- Eliminate memory and arithmetic faults.
- Validate all input before use.
- Demonstrate resilience against malformed files.

## Key features

- Fixed memory use with no dynamic allocation
- Precise reporting of the damaged byte
- Optional recovery that continues after an invalid record
- Text or JSON output, from a file or standard input
- Hardened build and a fuzz target that verifies program guarantees

## Technical architecture

1. **Binary file.** A sequence of 24-byte records.
2. **Read 24 bytes.** Exactly one record goes into one fixed buffer. A short read is reported as damage.
3. **Check the length.** Only 0 to 12 is accepted, because the payload is 12 bytes long.
4. **Check the count.** Zero and negative counts are refused before any division.
5. **Print safely.** The payload is shown as hexadecimal, so it never needs a text terminator.

**Built with:** C17, GCC and Clang analyzers, AddressSanitizer, libFuzzer, Python tests

## Installation and usage

Linux with GCC, Python 3 and make. Clang is needed for the fuzzer.

```
# Build and run every test
make test

# Static analysis with GCC and Clang
make analyze

# Run the fuzzer for a minute
make fuzz
```

`original/` holds the version handed in as coursework, which the tests compare with.

## Results and testing

Passed all 37 coursework cases under sanitizers, and processed 45.9 million fuzzing inputs without a fault. 12 test groups, with 37 coursework cases and 500 random files.

### Vulnerability analysis

The supplied program trusted numbers read from a file. They controlled allocation sizes, a division and an array index. One branch freed the same memory twice, and another wrote to it after it was freed.

GCC's analyzer flagged the double free, the use after free and the file-controlled divisor. Manual review found faults it missed, including text fields with no guaranteed terminator and damaged files that looked complete.

### Secure redesign

The replacement reads exactly 24 bytes at a time into one fixed buffer, checks the length and count, and prints the payload as hexadecimal. It needs no heap allocation, so that group of faults cannot return.

### Test strategy

A Python driver generated binary files at and around each limit: lengths of 0, 11, 12 and 13, zero and negative counts, files one byte short or long, and up to 1,000 records. It checked the exit code, output and error message for each.

### Fuzzing and hardening

The parser was later restructured into a reusable library and a command line program, with output verified against the coursework version.

Coverage-guided fuzzing then processed 45.9 million inputs in two minutes, confirming that only valid records are accepted. Randomised files are compared with an independent Python model, and memory leak detection is included.

## Scope and limitations

- The supplied original was analysed without being run.
- Fuzzing raises confidence. It does not prove that no fault exists.

## What I learned

- A fixed buffer and checks before use remove whole groups of faults, not only single ones.
- Analysis tools and manual review find different problems. The compiler warnings missed the unterminated text fields.

## Origin

Completed coursework for Secure Programming, Al Ain University, later extended. All names, addresses and data in the examples are fictional.

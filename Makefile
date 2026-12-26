WARN = -std=c17 -Wall -Wextra -Wconversion -Wshadow -Wformat=2 -Werror
SAFE = -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
HARD = -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now
SRC = src/records.c src/main.c
FUZZ_SECONDS = 60

secure_records: $(SRC) src/records.h
	gcc $(WARN) $(HARD) $(SRC) -o $@

checked: $(SRC) src/records.h
	gcc $(WARN) $(SAFE) $(SRC) -o secure_records_checked

analyze:
	gcc $(WARN) -O2 -fanalyzer -c src/records.c -o /dev/null
	gcc $(WARN) -O2 -fanalyzer -c src/main.c -o /dev/null
	clang --analyze -Xanalyzer -analyzer-werror -std=c17 $(SRC)

test: secure_records checked
	python3 tests/test_records.py ./secure_records_checked
	python3 tests/test_records.py ./secure_records

fuzz: fuzz/fuzz_records.c src/records.c
	clang -std=c17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all fuzz/fuzz_records.c src/records.c -o fuzz_records
	mkdir -p corpus && ./fuzz_records -max_total_time=$(FUZZ_SECONDS) -max_len=240 -print_final_stats=1 corpus

coverage: $(SRC)
	gcc -std=c17 -O0 --coverage $(SRC) -o secure_records_coverage
	python3 tests/test_records.py ./secure_records_coverage
	gcov -n secure_records_coverage-records.gcda secure_records_coverage-main.gcda

clean:
	rm -rf secure_records secure_records_checked secure_records_coverage fuzz_records corpus *.gcda *.gcno *.gcov *.plist

.PHONY: checked analyze test fuzz coverage clean

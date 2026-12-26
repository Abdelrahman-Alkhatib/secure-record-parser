"""Runs the program against files built at and around every limit, then against random files.

  python3 tests/test_records.py ./secure_records

Expected results come from the small model below, which is written separately from the C code.
"""
from __future__ import annotations

import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = str(ROOT / "secure_records_checked")
LOW, HIGH = -(2**31), 2**31 - 1


def record(length=3, count=2, tag=b"DEMO", payload=b"ABC") -> bytes:
    return struct.pack("<4sii12s", tag, length, count, payload)


def model(data: bytes, go_on=False) -> tuple[int, list[str]]:
    lines, bad = [], False
    for at in range(0, len(data), 24):
        part = data[at:at + 24]
        if len(part) == 24:
            tag, length, count, payload = struct.unpack("<4sii12s", part)
            if 0 <= length <= 12 and count >= 1:
                lines.append(f"tag={tag.hex().upper()} length={length} count={count} payload={payload[:length].hex().upper()}")
                continue
        bad = True
        if not go_on:
            break
    return int(bad), lines


def run(*args, data=b"", **more):
    return subprocess.run([PROGRAM, *args], input=data, capture_output=True, timeout=20, **more)


class Records(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "input.bin"

    def check(self, data: bytes, status: int | None = None):
        self.file.write_bytes(data)
        r = run(str(self.file))
        code, lines = model(data)
        self.assertEqual((r.returncode, r.stdout.decode().splitlines()), (code, lines), r.stderr[:400])
        self.assertEqual(bool(r.stderr), bool(code))
        if status is not None:
            self.assertEqual(code, status)
        return r

    def test_length_limits(self):
        for length, status in ((0, 0), (1, 0), (11, 0), (12, 0), (LOW, 1), (-1, 1), (13, 1), (HIGH, 1)):
            with self.subTest(length=length):
                self.check(record(length=length, payload=b"ABCDEFGHIJKL"), status)

    def test_count_limits(self):
        for count, status in ((1, 0), (2, 0), (HIGH - 1, 0), (HIGH, 0), (LOW, 1), (-1, 1), (0, 1)):
            with self.subTest(count=count):
                self.check(record(count=count), status)

    def test_number_of_records(self):
        for n in (0, 1, 2, 3, 1000):
            with self.subTest(records=n):
                self.check(record() * n, 0)

    def test_file_sizes(self):
        for size, status in ((1, 1), (23, 1), (24, 0), (25, 1), (47, 1), (48, 0), (49, 1)):
            with self.subTest(size=size):
                self.check((record() * 3)[:size], status)

    def test_stops_at_the_first_bad_record(self):
        for bad in range(3):
            with self.subTest(position=bad):
                self.check(b"".join(record(count=0 if n == bad else 1) for n in range(3)), 1)

    def test_bytes_are_never_treated_as_text(self):
        for tag, payload in ((b"\xff\xfe\n%", b"%s%n%x\0\n\x1b[2"), (b"\0\0\0\0", b"\0" * 12)):
            with self.subTest(tag=tag):
                self.check(record(12, 1, tag, payload), 0)

    def test_wrong_use_and_failing_files(self):
        self.file.write_bytes(record())
        for args in ([], ["a", "b"], ["--nope", str(self.file)], [str(self.file), "--nope"], [str(self.file.parent / "absent")], [str(self.file.parent)]):
            with self.subTest(args=args[:1]):
                r = run(*args)
                self.assertEqual((r.returncode, r.stdout), (2, b""))
        with open("/dev/full", "wb") as full:
            self.assertEqual(subprocess.run([PROGRAM, str(self.file)], stdout=full, stderr=subprocess.DEVNULL).returncode, 2)

    def test_going_on_after_a_bad_record(self):
        data = record(1) + record(99) + record(2) + record(count=0) + record(3) + b"xyz"
        self.file.write_bytes(data)
        r = run("--all", str(self.file))
        self.assertEqual((r.returncode, r.stdout.decode().splitlines()), model(data, True))
        self.assertIn(b"Byte 24:", r.stderr)
        self.assertIn(b"Byte 72:", r.stderr)
        self.assertIn(b"3 valid, 3 refused.", r.stderr)

    def test_json_lines(self):
        data = record() * 2
        rows = [json.loads(x) for x in run("--json", "-", data=data).stdout.splitlines()]
        self.assertEqual([r["offset"] for r in rows], [0, 24])
        self.assertEqual(rows[0]["payload"], "414243")

    def test_standard_input(self):
        self.assertEqual(run("-", data=record() + b"!").returncode, 1)

    def test_500_random_files_agree_with_the_model(self):
        rng = random.Random(1)
        edges = [LOW, -1, 0, 1, 11, 12, 13, HIGH]
        for _ in range(500):
            data = b"".join(record(rng.choice(edges + [5] * 12), rng.choice(edges + [7] * 12), rng.randbytes(4), rng.randbytes(12)) for _ in range(rng.randrange(6)))
            data = data[:len(data) - rng.choice([0, 0, 0, 1, 7])] if data else data
            self.check(data)

    @unittest.skipUnless((ROOT / "original").exists(), "coursework version not present")
    def test_same_output_as_the_coursework_version(self):
        old = Path(self.file.parent) / "old"
        subprocess.run(["gcc", "-std=c17", "-O1", str(ROOT / "original" / "secure_records.c"), "-o", str(old)], check=True)
        for data in (b"", record(), record() * 5, record() + b"x", record(count=0), record() + record(13) + record()):
            self.file.write_bytes(data)
            a, b = subprocess.run([str(old), str(self.file)], capture_output=True), run(str(self.file))
            self.assertEqual((a.returncode, a.stdout), (b.returncode, b.stdout))


if __name__ == "__main__":
    if len(sys.argv) > 1:
        PROGRAM = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()

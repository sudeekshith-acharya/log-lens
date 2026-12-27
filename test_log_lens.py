"""Tests for log-lens. Run with: python3 -m unittest discover -s tests"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import log_lens


GOOD_LINE = (
    '203.0.113.24 - - [27/Dec/2026:21:00:11 +0530] '
    '"GET /projects HTTP/1.1" 200 1840 "-" "Mozilla/5.0"'
)
NOT_FOUND_LINE = (
    '91.198.174.192 - - [27/Dec/2026:22:00:04 +0530] '
    '"GET /.env HTTP/1.1" 404 162 "-" "python-requests/2.31"'
)


class ParseLineTest(unittest.TestCase):
    def test_reads_the_fields_that_matter(self):
        entry = log_lens.parse_line(GOOD_LINE)
        self.assertEqual(entry["ip"], "203.0.113.24")
        self.assertEqual(entry["method"], "GET")
        self.assertEqual(entry["path"], "/projects")
        self.assertEqual(entry["status"], 200)

    def test_ignores_lines_that_are_not_requests(self):
        self.assertIsNone(log_lens.parse_line("# comment"))
        self.assertIsNone(log_lens.parse_line(""))
        self.assertIsNone(log_lens.parse_line("garbage in, garbage out"))


class SummarizeTest(unittest.TestCase):
    def setUp(self):
        self.entries = log_lens.parse_lines(
            [GOOD_LINE, NOT_FOUND_LINE, GOOD_LINE]
        )

    def test_counts_requests_and_addresses(self):
        summary = log_lens.summarize(self.entries)
        self.assertEqual(summary["requests"], 3)
        self.assertEqual(summary["unique_ips"], 2)

    def test_top_ip_is_the_one_that_asked_twice(self):
        summary = log_lens.summarize(self.entries)
        self.assertEqual(summary["top_ips"][0], ("203.0.113.24", 2))

    def test_counts_404s_separately(self):
        summary = log_lens.summarize(self.entries)
        self.assertEqual(summary["not_found"], 1)
        self.assertEqual(summary["top_not_found"], [("/.env", 1)])

    def test_error_requests_include_4xx_and_5xx(self):
        summary = log_lens.summarize(self.entries)
        self.assertEqual(summary["error_requests"], 1)


class ScannerTest(unittest.TestCase):
    def test_flags_an_address_that_only_gets_errors(self):
        lines = [
            '91.198.174.192 - - [27/Dec/2026:22:00:00 +0530] '
            '"GET /secret{0} HTTP/1.1" 404 162 "-" "python-requests"'.format(i)
            for i in range(25)
        ]
        entries = log_lens.parse_lines(lines)
        flagged = log_lens.flag_scanners(entries)
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["ip"], "91.198.174.192")
        self.assertEqual(flagged[0]["requests"], 25)
        self.assertEqual(flagged[0]["error_ratio"], 1.0)

    def test_does_not_flag_a_normal_reader(self):
        lines = [GOOD_LINE for _ in range(30)]
        entries = log_lens.parse_lines(lines)
        self.assertEqual(log_lens.flag_scanners(entries), [])

    def test_ignores_an_address_below_the_request_threshold(self):
        lines = [
            '91.198.174.192 - - [27/Dec/2026:22:00:00 +0530] '
            '"GET /.env HTTP/1.1" 404 162 "-" "python-requests"'
            for _ in range(5)
        ]
        entries = log_lens.parse_lines(lines)
        self.assertEqual(log_lens.flag_scanners(entries), [])


class CommandLineTest(unittest.TestCase):
    def test_json_output_round_trips(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(GOOD_LINE + "\n" + NOT_FOUND_LINE + "\n")
            path = handle.name
        try:
            with tempfile.TemporaryFile("w+") as out:
                stdout, sys.stdout = sys.stdout, out
                try:
                    code = log_lens.main([path, "--json"])
                finally:
                    sys.stdout = stdout
                out.seek(0)
                data = json.loads(out.read())
        finally:
            os.unlink(path)
        self.assertEqual(code, 0)
        self.assertEqual(data["requests"], 2)
        self.assertEqual(data["unique_ips"], 2)

    def test_missing_file_exits_with_an_error(self):
        self.assertEqual(log_lens.main(["/no/such/file.log"]), 1)


if __name__ == "__main__":
    unittest.main()

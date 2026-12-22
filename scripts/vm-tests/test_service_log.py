"""Comparing two readings of the service log, whose oldest lines age out."""
import json
import subprocess
import unittest
from pathlib import Path

GUEST = Path(__file__).with_name("cases_protection_extra.rb")
SCRIPT = """
require 'json'
require 'time'
def check(value, message)
  raise message unless value
end
load ARGV.fetch(0)
baseline, lines, now = JSON.parse(STDIN.read)
begin
  puts JSON.generate(lines: own_lines_after(baseline, lines, now: Time.iso8601(now)))
rescue RuntimeError => error
  puts JSON.generate(error: error.message)
end
"""
NOW = "2026-01-02T03:10:00Z"
# The five-minute window starts at 03:05:00.
AGED = ["2026-01-02T03:04:10Z start", "2026-01-02T03:04:59Z [guard] flush"]
KEPT = ["2026-01-02T03:05:00Z [guard] flush", "2026-01-02T03:08:00Z reroute"]
NEW = ["2026-01-02T03:09:00Z spawning openconnect (attempt 1, own)"]


def after(baseline, lines):
    out = subprocess.run(("ruby", "-e", SCRIPT, str(GUEST)), input=json.dumps([baseline, lines, NOW]),
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


class ServiceLogReadings(unittest.TestCase):
    def test_new_lines_are_found_whether_or_not_old_ones_aged_out(self):
        for gone in range(3):
            with self.subTest(gone=gone):
                self.assertEqual(after(AGED + KEPT, (AGED + KEPT)[gone:] + NEW), {"lines": NEW})
        self.assertEqual(after(AGED, NEW), {"lines": NEW})
        self.assertEqual(after([], NEW), {"lines": NEW})
        self.assertEqual(after(AGED + KEPT, KEPT), {"lines": []})

    def test_a_repeated_line_counts_once_per_writing(self):
        twice = [KEPT[0], KEPT[0]]
        self.assertEqual(after(AGED + twice, twice + [KEPT[0]]), {"lines": [KEPT[0]]})

    def test_a_cut_or_replaced_log_still_fails(self):
        lost = {"error": "The background service log lost lines during sampling"}
        for lines in (NEW, [], KEPT[1:] + NEW, [KEPT[0]] + NEW):
            with self.subTest(lines=lines):
                self.assertEqual(after(AGED + KEPT, lines), lost)


if __name__ == "__main__":
    unittest.main()

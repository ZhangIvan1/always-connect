"""Every fault the guest worker can inject has to be used by a case."""

import re
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parent


class FaultsUsedTest(unittest.TestCase):
    def test_no_fault_is_left_without_a_case(self):
        worker = (RUNNER / "faults.rb").read_text(encoding="utf-8")
        table = re.search(r"FAULTS = \{(.*?)\}\.freeze", worker, re.S)[1]
        names = re.findall(r"'([a-z0-9-]+)' =>", table)
        self.assertGreater(len(names), 10)
        users = "".join(path.read_text(encoding="utf-8") for path in sorted(RUNNER.glob("cases_*.rb")))
        users += (RUNNER / "tun_crash_measurement.rb").read_text(encoding="utf-8")
        users += worker.replace(table, "")
        unused = [name for name in names if f"with_fault('{name}'" not in users and f"fault: '{name}'" not in users]
        self.assertEqual(unused, [])


if __name__ == "__main__":
    unittest.main()

"""Verify the supervisor's host command boundary on each exit path."""

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import batch
import regression


class HostIsolationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.repo = Path(__file__).resolve().parents[2]
        self.host = SimpleNamespace(
            REPO=self.repo, WORK=self.work, BASE="alwaysconnect-base",
            source_sha=lambda: "test-sha", command=self.command, tart=self.tart,
        )
        self.forwarding = "0"
        self.snapshots = 0

    def command(self, *args, **kwargs):
        if args == ("/sbin/ifconfig", "-l"):
            self.snapshots += 1
            return SimpleNamespace(stdout="lo0 en0 utun1")
        if args == ("/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"):
            return SimpleNamespace(stdout=self.forwarding)
        if args == ("/usr/sbin/sysctl", "-n", "net.inet.ip.check_interface"):
            return SimpleNamespace(stdout="1")
        self.assertEqual(args, ("git", "status", "--porcelain"))
        return SimpleNamespace(stdout="")

    def tart(self, *args, **kwargs):
        self.assertEqual(args, ("list", "--format", "json"))
        return SimpleNamespace(stdout=json.dumps([
            {"Name": self.host.BASE, "Source": "local", "Running": False},
        ]))

    def system_process(self, args, **kwargs):
        if args[0] == "/usr/bin/pgrep":
            self.assertIn(args, [
                ("/usr/bin/pgrep", "-x", name) for name in ("InternetSharing", "bootpd", "gvproxy")
            ] + [("/usr/bin/pgrep", "-f", r"(^|/)tart run( |$)")])
            return SimpleNamespace(returncode=1, stdout="")
        self.assertEqual(args, ("/usr/bin/ruby", self.repo / "scripts/vm-tests/guest.rb", "identity"))
        return SimpleNamespace(returncode=2, stderr="Requires the dedicated virtual machine")

    def launch(self, *, worker_exit=0, diagnostic=False, regression_mode=False, network_changes=False):
        data = batch.catalogue(self.repo)
        selected = ["SVC-01"]
        state = regression.begin(self.work, "test-sha", "test-candidate", data, 1, "all",
                                 selected_ids=selected) if regression_mode else None

        def worker(_host, args, _log, **kwargs):
            if args[0] == "_interrupt-worker":
                self.assertTrue(kwargs["interrupt_test"])
                return 130, True
            if worker_exit == 0:
                groups = args[args.index("--groups") + 1:]
                cases = {row["id"]: {"group": row["group"], "priority": row["priority"], "status": "pass"}
                         for row in data["case"]
                         if row["group"] in groups and (not (diagnostic or regression_mode) or row["id"] in selected)}
                path = Path(args[args.index("--report") + 1])
                batch.write_report(path, {"cases": cases, "run_completed": True,
                                          "vm_counts": [{"count": 2}], "queued": ["later"]})
            if network_changes:
                self.forwarding = "1"
            return worker_exit

        with (
            patch.object(batch.subprocess, "run", side_effect=self.system_process),
            patch.object(batch.os, "statvfs", return_value=SimpleNamespace(f_bavail=80, f_frsize=1 << 30)),
            patch.object(batch, "run_worker", side_effect=worker),
        ):
            code = batch.launch(self.host, ["smoke", "cisco-startup"], 2,
                                case_id="SVC-01" if diagnostic else None, regression_state=state)
        pattern = "diagnostic-*.json" if diagnostic else "acceptance-*.json"
        path = next(path for path in self.work.glob(pattern) if not path.name.endswith(".worker.json"))
        result = json.loads(path.read_text())
        self.assertEqual(result["cases"]["HOST-04"]["status"], "not-run")
        self.assertIn("Requires access", result["cases"]["HOST-04"]["notes"])
        self.assertEqual(result["disk_cleanup"]["final"]["test_clones"], [])
        self.assertEqual(result["disk_cleanup"]["final"]["candidate_images"], [])
        return code, result

    def test_normal_completion_and_live_interrupt_drill_use_only_system_and_tart(self):
        code, result = self.launch()
        self.assertEqual(code, 0)
        self.assertEqual(result["cases"]["HOST-03"]["status"], "pass")
        self.assertEqual(result["cases"]["HOST-07"]["status"], "pass")
        self.assertEqual(self.snapshots, 3)
        self.assertTrue(result["host_network"]["unchanged"])

    def test_diagnostic_passes_with_host_app_check_unexecuted(self):
        code, result = self.launch(diagnostic=True)
        self.assertEqual(code, 0)
        self.assertEqual(result["cases"]["SVC-01"]["status"], "pass")
        self.assertEqual(self.snapshots, 2)

    def test_regression_stop_compares_network_leaves_pending_work(self):
        code, result = self.launch(worker_exit=130, regression_mode=True)
        self.assertEqual(code, 130)
        self.assertEqual(result["cases"]["HOST-02"]["status"], "not-run")
        self.assertEqual(result["cases"]["HOST-03"]["status"], "pass")
        self.assertEqual(self.snapshots, 2)
        saved = regression.load(self.work)
        self.assertEqual(saved["phase"], "incomplete")
        self.assertEqual(saved["summary"]["pending_case_ids"], ["SVC-01"])
        self.assertIn("`HOST-04` · 未执行", (self.work / "regression.md").read_text())

    def test_network_change_is_reported_as_exit_six_even_when_worker_was_interrupted(self):
        code, result = self.launch(worker_exit=130, regression_mode=True, network_changes=True)
        self.assertEqual(code, batch.HOST_NETWORK_CHANGED)
        self.assertEqual(result["cases"]["HOST-03"]["status"], "fail")
        self.assertEqual(result["host_network"], {"unchanged": False, "changes": ["forwarding: 0 -> 1"]})
        self.assertEqual(regression.load(self.work)["exit_code"], batch.HOST_NETWORK_CHANGED)


if __name__ == "__main__":
    unittest.main()

"""The guest DNS peer gets a bounded start window and explains a silent peer."""

import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import host


def dig_error(code):
    return subprocess.CalledProcessError(code, ("ssh", "dig"))


class GuestStub:
    def __init__(self, replies, printed="", inputs="/Volumes/My Shared Files/input/c"):
        self.replies = list(replies)
        self.printed = printed
        self.inputs = inputs
        self.calls = []
        self.roots = []
        self.log = []

    def call(self, *args, **kwargs):
        self.calls.append(args)
        self.log.append(args)
        if args[0] != "/usr/bin/dig":
            return SimpleNamespace(stdout="Syntax OK\n")
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return SimpleNamespace(stdout=reply)

    def root(self, *args, **kwargs):
        self.roots.append(args)
        self.log.append(args)
        if args[:2] == ("/bin/launchctl", "print"):
            return SimpleNamespace(stdout=self.printed)
        if args[0] == "/usr/bin/mktemp":
            return SimpleNamespace(stdout="/var/root/alwaysconnect-vm.AbCd1234\n")
        return SimpleNamespace(stdout="")


class DnsPeerStartTest(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(host.time, "sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_waits_through_a_slow_first_start(self):
        guest = GuestStub([dig_error(9), subprocess.TimeoutExpired("dig", 8), "203.0.113.32\n"])
        host.await_dns_peer(guest, "192.168.127.2", host.DNS_JOB)
        digs = [args for args in guest.calls if args[0] == "/usr/bin/dig"]
        self.assertEqual(len(digs), 3)
        self.assertIn("@192.168.127.2", digs[0])
        self.assertEqual(guest.roots, [])

    def test_a_wrong_answer_fails_at_once(self):
        guest = GuestStub(["198.51.100.1\n"])
        with self.assertRaisesRegex(RuntimeError, "did not return its test address"):
            host.await_dns_peer(guest, "192.168.127.2", host.DNS_JOB)

    def test_other_dig_or_ssh_failures_are_not_retried(self):
        guest = GuestStub([dig_error(255)])
        with self.assertRaises(subprocess.CalledProcessError):
            host.await_dns_peer(guest, "192.168.127.2", host.DNS_JOB)

    def test_a_silent_peer_reports_launchd_run_record(self):
        printed = ("system/com.alwaysconnect.vm-tests.dns = {\n\tstate = waiting\n\truns = 2\n"
                   "\tlast exit code = 1\n\tsockets = {\n\t\tstate = active\n\t}\n}\n")
        guest = GuestStub([dig_error(9)] * 3, printed=printed)
        with patch.object(host.time, "monotonic", side_effect=[0, 1, 2, 31]):
            with self.assertRaises(RuntimeError) as raised:
                host.await_dns_peer(guest, "192.168.127.2", host.DNS_JOB)
        self.assertEqual(str(raised.exception), "The guest DNS fixture did not answer within 30 s "
                                                "(state = waiting, runs = 2, last exit code = 1)")
        self.assertEqual(guest.roots, [("/bin/launchctl", "print", f"system/{host.DNS_JOB}")])

    def test_socket_job_reads_the_shared_fixture_before_launchd_starts_it(self):
        guest = GuestStub([])
        with host.guest_socket_job(guest, host.DNS_JOB, ("system-dns", "{}"), {}):
            pass
        fixture = "/Volumes/My Shared Files/input/c/scripts/vm-tests/fixtures.rb"
        self.assertEqual(guest.calls, [("/usr/bin/ruby", "-c", fixture)])
        self.assertEqual(guest.log[0], ("/usr/bin/ruby", "-c", fixture))
        self.assertIn(("/bin/launchctl", "bootout", f"system/{host.DNS_JOB}"), guest.log)


if __name__ == "__main__":
    unittest.main()

import subprocess
import sys
import unittest
from pathlib import Path

from sharing_cases import _replacement_badge

HELPER = Path(__file__).with_name("tcp.rb")


@unittest.skipUnless(sys.platform == "darwin", "runs the guest's system Ruby")
class GuestTCPTest(unittest.TestCase):
    def ruby(self, body):
        return subprocess.run(("/usr/bin/ruby", "-r", str(HELPER), "-e", body),
                              capture_output=True, text=True, timeout=20, check=True).stdout.strip()

    def test_a_closed_port_is_refused(self):
        # Socket.tcp(connect_timeout:) reported this as connected on macOS 27.
        self.assertEqual(self.ruby(
            "port = TCPServer.open('127.0.0.1', 0) { |server| server.addr[1] }\n"
            "begin; guest_tcp('127.0.0.1', port, 2) { puts 'connected' }\n"
            "rescue Errno::ECONNREFUSED; puts 'refused'; end"), "refused")

    def test_an_open_port_connects_and_closes_after_the_block(self):
        self.assertEqual(self.ruby(
            "TCPServer.open('127.0.0.1', 0) do |server|\n"
            "  kept = nil\n"
            "  guest_tcp('127.0.0.1', server.addr[1], 2) { |peer| kept = peer; puts peer.closed? }\n"
            "  puts kept.closed?\nend"), "false\ntrue")

    def test_the_socks_fixture_accepts_an_ipv6_association_address(self):
        # sing-box asks for UDP with [::]:0; the fixture used to hang up (HY-01, TUN-08).
        fixtures = HELPER.with_name("fixtures.rb")
        self.assertEqual(self.ruby(
            f"load {str(fixtures)!r}\n"
            "print destination(StringIO.new(([0] * 18).pack('C*')), 4).inspect"),
            '["::", 0]')


class ShareSheetTest(unittest.TestCase):
    def test_the_dns_row_is_found_when_vision_drops_a_character(self):
        badge = {"text": "替換", "x": 0.717, "y": 0.304}
        for title in ("Cisco 的 DNS", "Cisco DNS", "Cisco #9 DNS"):
            self.assertEqual(_replacement_badge([{"text": title, "x": 0.309, "y": 0.296}, badge]), badge)
        self.assertIsNone(_replacement_badge([{"text": "出口保护", "x": 0.309, "y": 0.296}, badge]))


if __name__ == "__main__":
    unittest.main()

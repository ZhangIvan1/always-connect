import copy
import unittest
from unittest.mock import Mock, patch

from quality_system_cases import _assert_perf
from quality_ui_cases import GuestUI, _neighboring_caption, _parse_rate, _proxy_menu_health, _speed_regions


def row(text, x, y):
    return {"text": text, "x": x, "y": y}


class QualityObservations(unittest.TestCase):
    def test_speed_uses_download_from_each_column(self):
        width, height = 2048, 1536
        pixels = bytearray([155]) * (width * height * 3)

        def ink(left, right, top=0.551, bottom=0.565):
            for y in range(round(top * height), round(bottom * height)):
                for x in range(round(left * width), round(right * width)):
                    pixels[(y * width + x) * 3:(y * width + x) * 3 + 3] = b"\x30\x30\x30"

        # "↓ 2.1 MB/s" and "↓ 0 B/s": an arrow, a space, then the value.
        for arrow, value in ((0.625, 0.6377), (0.7651, 0.7783)):
            ink(arrow, arrow + 0.0073)
            ink(value, value + 0.04)
        frame = (bytes(pixels), width, height)
        screen = [
            row("分流代理", 0.66, 0.23),
            row("• 代理", 0.6374, 0.5349), row("直连", 0.7849, 0.5349),
            row("小 2.1 MB/s", 0.658, 0.558), row("$ 0 B/s", 0.795, 0.558),
            row("↑ 6 KB/s", 0.643, 0.578), row("↑ 0 B/s", 0.785, 0.578),
        ]
        regions = _speed_regions(screen, frame)
        self.assertEqual(set(regions), {"代理", "直连"})
        self.assertGreater(regions["代理"][1], 0.5349)
        self.assertLess(regions["代理"][1] + regions["代理"][3], 0.572)
        for label, arrow_end, value in (("代理", 0.6323, 0.6377), ("直连", 0.7724, 0.7783)):
            self.assertTrue(arrow_end < regions[label][0] < value)
        # Vision may or may not merge the colored dot into a label's box.
        # The crop follows the drawn arrow, not the label's center.
        for shift in (-0.006, 0.006):
            moved = [row(r["text"], r["x"] + shift, r["y"]) if r["y"] == 0.5349 else r for r in screen]
            self.assertEqual(_speed_regions(moved, frame), regions)
        # Icons read as characters, and the network card's own 代理 label.
        icons = [row({"• 代理": "Q 代理", "直连": "入 直连"}.get(r["text"], r["text"]), r["x"], r["y"]) for r in screen]
        self.assertEqual(_speed_regions([row("代理", 0.803, 0.478), *icons], frame), regions)
        self.assertEqual(_speed_regions(screen, (bytes([155]) * (width * height * 3), width, height)), {})
        self.assertEqual(_parse_rate("2.1 MB/s"), 2_100_000)
        self.assertEqual(_parse_rate("0 B/S"), 0)
        self.assertIsNone(_parse_rate("↑ 6 KB/s"))
        self.assertIsNone(_parse_rate("• O B/s"))
        self.assertEqual(_parse_rate("O B/s"), 0)
        self.assertEqual(_speed_regions([r for r in screen if r["text"] != "直连"], frame), {})

    def test_panel_survives_the_local_network_question(self):
        asked = [row("Allow “AlwaysConnect” to find", 0.5, 0.29), row("devices on local networks?", 0.5, 0.31)]
        panel = [row("网络仍处暂停", 0.7, 0.1)]
        guest = Mock()
        guest.approve_local_network_prompt.return_value = True
        reads = iter([asked, panel])
        with patch("quality_ui_cases._open_panel", return_value=lambda: next(reads)) as opened:
            self.assertEqual(GuestUI(guest).panel()(), panel)
        self.assertEqual(opened.call_count, 2)
        # The question can also come before the panel is up. Without one, a
        # panel that does not open stays a failure.
        with patch("quality_ui_cases._open_panel", side_effect=[RuntimeError("closed"), lambda: panel]):
            self.assertEqual(GuestUI(guest).panel()(), panel)
        guest.approve_local_network_prompt.return_value = False
        with patch("quality_ui_cases._open_panel", side_effect=RuntimeError("closed")), self.assertRaises(RuntimeError):
            GuestUI(guest).panel()

    def test_proxy_health_is_associated_with_the_named_row(self):
        rows = [row("VM SOCKS5", 0.35, 0.27), row("正常", 0.33, 0.3),
                row("VM second SOCKS5", 0.37, 0.36), row("连不上", 0.34, 0.39)]
        self.assertTrue(_neighboring_caption(rows, "VM second SOCKS5", ["连不上"]))
        self.assertFalse(_neighboring_caption(rows, "VM SOCKS5", ["连不上"]))
        menu = [row("VM SOCKS5：正常 · 2 ms", 0.75, 0.2), row("VM second SOCKS5: 1 ms", 0.76, 0.23)]
        self.assertTrue(_proxy_menu_health(menu, "VM SOCKS5", "正常"))
        self.assertTrue(_proxy_menu_health(menu, "VM second SOCKS5", "正常"))
        self.assertFalse(_proxy_menu_health(menu, "VM second SOCKS5", "连不上"))

    def test_performance_comparison_rejects_median_regression_and_growth(self):
        metrics = {"footprint_bytes": 4 * 1024**2, "cpu_percent": 0.0, "idle_wakeups_per_second": 1}
        run = {phase: {name: {"medians": metrics.copy(), "samples": [metrics.copy() for _ in range(4)]}
                       for name in ("app", "background_service")}
               for phase in ("disabled", "protected_idle", "protected_active", "recovered")}
        _assert_perf(run, run)
        for name, value in (("cpu_percent", 2), ("idle_wakeups_per_second", 11)):  # 11: a 10 Hz timer left running
            regression = copy.deepcopy(run)
            regression["disabled"]["app"]["medians"][name] = value
            with self.assertRaisesRegex(RuntimeError, name):
                _assert_perf(run, regression)
        growth = copy.deepcopy(run)
        growth["protected_idle"]["background_service"]["samples"][-1]["footprint_bytes"] = 13 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "footprint did not settle"):
            _assert_perf(run, growth)
        kept = copy.deepcopy(run)
        kept["recovered"]["app"]["medians"]["footprint_bytes"] = 13 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "retained more than 8 MiB"):
            _assert_perf(kept, kept)

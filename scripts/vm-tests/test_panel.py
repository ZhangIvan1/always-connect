"""Offline checks for finding the guest menu panel with incomplete OCR."""

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from console import menu_bar_icon
from lifecycle_cases import _open_panel
from protection_cases import _panel_caption


class MenuBarIconTests(unittest.TestCase):
    """At ten o'clock the clock grows by a digit and moves the icon."""

    def bar(self, items, *, shade=60):
        width = 2048
        pixels = bytearray([230]) * (width * 60 * 3)
        for left, right in items:
            for y in range(16, 42):
                pixels[(y * width + left) * 3:(y * width + right) * 3] = bytes([shade]) * ((right - left) * 3)
        return bytes(pixels), width, 60

    def test_the_icon_is_found_wherever_the_clock_puts_it(self):
        for shift in (0, 17, 40):
            others = [(left - shift, right - shift) for left, right in ((1526, 1557), (1600, 1625), (1674, 1701), (1746, 1990))]
            x, y = menu_bar_icon(*self.bar([(107, 763), *others]))
            self.assertAlmostEqual(x * 2048, 1541 - shift, delta=2)
            self.assertLess(y, 1)

    def test_a_bar_without_the_icon_or_not_drawn_yet_gives_nothing(self):
        self.assertIsNone(menu_bar_icon(*self.bar([(1300, 1990)])))
        self.assertIsNone(menu_bar_icon(*self.bar([])))


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.screen = Mock(width=1000, height=1000)
        self.frame = ""
        connection = MagicMock()
        self.guest = SimpleNamespace(
            inputs="/guest/fixture",
            graphical_call=Mock(side_effect=lambda _tool, window: SimpleNamespace(
                stdout="0.8 0.02" if window == "menu-button" else self.frame)),
            console=lambda: (connection, "fixture"),
            approve_local_network_prompt=Mock(return_value=False),
        )

        def await_condition(_seconds, message, predicate):
            if not predicate():
                raise RuntimeError(message)

        host = SimpleNamespace(Console=Mock(return_value=self.screen), OCR="ocr", await_condition=await_condition)
        for fixture in (patch("lifecycle_cases._host", return_value=host), patch("lifecycle_cases.time.sleep")):
            fixture.start()
            self.addCleanup(fixture.stop)

    def test_holding_panel_without_toolbar(self):
        rows = [{"text": text} for text in ("网络已拦截", "分流代理", "出口保护", "断线保护")]
        self.screen.text.side_effect = [[], rows, rows, rows]
        read = _open_panel(self.guest)
        self.screen.click.assert_called_once_with(800, 20)
        self.assertEqual(_panel_caption(read(), holding=True), "网络已拦截")

    def test_toolbar_missed_on_the_full_screen_is_read_from_the_panel(self):
        self.frame = "0.6 0.04 0.33 0.5"
        toolbar = [{"text": "诊断包"}, {"text": "恢复网络"}]
        self.screen.text.side_effect = lambda _ocr, region=None, image=None: (
            toolbar if region == (0.6, 0.04, 0.33, 0.5) else [{"text": "分流代理"}])
        self.assertEqual(_open_panel(self.guest)(), toolbar)
        self.screen.click.assert_not_called()

    def test_already_open_panel_with_toolbar(self):
        self.screen.text.return_value = [{"text": "诊断包"}, {"text": "恢复网络"}]
        _open_panel(self.guest)
        self.screen.click.assert_not_called()

    def test_panel_closed_by_the_local_network_prompt_is_opened_again(self):
        prompt = [{"text": "devices on local networks"}]
        panel = [{"text": "诊断包"}, {"text": "恢复网络"}]
        self.screen.text.side_effect = [[], prompt, prompt, [], panel, panel]
        _open_panel(self.guest)
        self.guest.approve_local_network_prompt.assert_called_once_with()
        self.assertEqual(self.screen.click.call_count, 2)

    def test_settings_labels_alone_do_not_confirm_a_panel(self):
        self.screen.text.return_value = [{"text": "分流代理 出口保护 断线保护"}]
        self.screen.screenshot.return_value = b"image"
        with tempfile.TemporaryDirectory() as directory:
            self.guest.evidence_dir = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "panel or its toolbar did not show"):
                _open_panel(self.guest)
            self.assertEqual((Path(directory) / "panel-not-open.png").read_bytes(), b"image")

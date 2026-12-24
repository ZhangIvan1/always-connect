"""Offline checks for what the panel and wizard cases read off the screen."""

from contextlib import nullcontext
import unittest
from unittest.mock import Mock, patch

from quality_ui_cases import _repeated_sentence
from ui_flow_cases import (
    BLAMES_ANOTHER, FlowUI, _healthy_card, _milliseconds, _printable, _slow_local_card, _switch_is_on,
)

from ui_settings_cases import SettingsUI


def rows(*texts):
    return [{"text": text, "x": 0.5, "y": 0.5} for text in texts]


class UIFlowReadings(unittest.TestCase):
    def test_switch_colour_left_of_its_middle(self):
        width, x, y = 100, 50, 3

        def frame(colour):
            pixels = bytearray(width * 6 * 3)
            start = (y * width + x - 20) * 3
            pixels[start:start + 3] = bytes(colour)
            return pixels

        self.assertIs(_switch_is_on(frame((0, 112, 245)), width, x, y), True)
        for off in ((255, 255, 255), (228, 228, 230)):
            self.assertIs(_switch_is_on(frame(off), width, x, y), False)
        # Neither: a frame not filled yet, a drop's red, the grey track.
        for neither in ((0, 0, 0), (200, 40, 40), (150, 150, 152)):
            self.assertIsNone(_switch_is_on(frame(neither), width, x, y))

    def test_a_switch_is_clicked_once_it_is_drawn_as_it_is(self):
        def pixels(colour):
            row = bytearray(200 * 3)
            row[80 * 3:80 * 3 + 3] = bytes(colour)
            return row

        frames = [(0, 0, 0), (255, 255, 255), (0, 112, 245)]
        screen = Mock(width=200)
        screen.frame_pixels.side_effect = [pixels(colour) for colour in frames]
        ui = FlowUI(None, None)
        ui.screen = lambda: nullcontext(screen)
        with patch("host.time.sleep"):
            ui.switch("断线保护", lambda: (100, 0), True, click=True)
        screen.click.assert_called_once_with(100, 0)
        # The pointer leaves the row clicked last before every look.
        self.assertEqual([call[0] for call in screen.method_calls],
                         ["move", "frame_pixels"] * 3 + ["click"])

        screen.reset_mock(side_effect=True)
        screen.frame_pixels.return_value = pixels((255, 255, 255))
        with self.assertRaisesRegex(RuntimeError, "断线保护 was not drawn on"):
            ui.switch("断线保护", lambda: (100, 0), True, click=True, seconds=0.6)
        screen.click.assert_not_called()

    def test_round_trip_reads_a_lone_zero(self):
        self.assertEqual(_milliseconds(rows("O ms")), 0)
        self.assertEqual(_milliseconds(rows("305", "ms")), 305)
        self.assertIsNone(_milliseconds(rows("测不到")))
        self.assertIsNone(_milliseconds([]))

    def test_replacing_a_field_selects_it_with_the_mouse(self):
        screen = Mock(width=2048, height=1536)
        ui = SettingsUI(None, None)
        ui.screen = lambda: nullcontext(screen)
        ui.window = lambda kind: (0, 0.05, 1, 0.83)
        ui.rows = lambda label=None, region=None: rows("还没保存密码", "地址")
        with patch("ui_settings_cases.time.sleep"), patch("host.time.sleep"):
            ui.field("地址", "vm-a.example:443", replace=True)
            ui.field("地址", "b")
        self.assertEqual([call[0] for call in screen.method_calls], ["click"] * 3 + ["macro", "click", "macro"])
        self.assertEqual([call.args[0] for call in screen.macro.call_args_list], ["vm-a.example:443", "b"])

    def test_card_needs_both_the_words_and_the_number(self):
        slow = "本机网络慢到路由器要304ms，正常在10ms内。检查网线和交换机。"
        self.assertTrue(_healthy_card({"words": "网络良好", "wired_ms": 1}))
        self.assertTrue(_slow_local_card({"words": slow, "wired_ms": 304}))
        for card in (None, {"words": "网络良好", "wired_ms": None}, {"words": "网络良好", "wired_ms": 304},
                     {"words": slow, "wired_ms": 1}):
            self.assertFalse(_healthy_card(card))
        for card in (None, {"words": slow, "wired_ms": 2}, {"words": "网络良好", "wired_ms": 304},
                     {"words": "外网慢", "wired_ms": 304}):
            self.assertFalse(_slow_local_card(card))
        self.assertFalse(any(text in slow for text in BLAMES_ANOTHER))

    def test_a_sentence_shown_twice(self):
        def panel(*lines):
            return [{"text": text, "x": 0.7, "y": 0.1 + index / 50} for index, text in enumerate(lines)]

        # As a held guest's panel read after the App came back from a crash.
        twice = panel("VPN-A", "• 未连接，网络仍处暂停・未连接，", "网络仍处暂停（断开即恢复直连）", "分流代理")
        self.assertEqual(_repeated_sentence(twice), "未连接网络仍处暂")
        self.assertEqual(_repeated_sentence(twice[::-1]), "未连接网络仍处暂")
        self.assertIsNone(_repeated_sentence(panel(
            "VPN-A", "• 未连接，网络仍处暂停（断开即恢复直连）", "断开 Cisco，恢复直连网络", "分流直连", "断线保护",
            "分流直连和断线保护跟着 Cisco，连上后生效", "设置 诊断包 恢复网络 退出")))

    def test_keychain_names_as_text_or_hex(self):
        name = '["vm-1a2b3c4d@account"]'
        text = '    "gena"<blob>="[\\"vm-1a2b3c4d@account\\"]"'
        self.assertIn("vm-1a2b3c4d@account", _printable(text))
        self.assertIn(name, _printable(f'    "gena"<blob>=0x{name.encode().hex().upper()}  "..."'))
        self.assertNotIn("vm-1a2b3c4d@account", _printable('    "gena"<blob>=<NULL>'))


if __name__ == "__main__":
    unittest.main()

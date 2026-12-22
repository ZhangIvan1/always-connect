"""Native configuration share actions and signed guest import cases."""

from contextlib import contextmanager
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

from console import run_ocr


def case_dns_21(guest, output):
    from lifecycle_cases import _guest_result, _host

    host = _host()
    case_id = "DNS-21"
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, case_id):
        host.launch_detached(guest, "case", f"{case_id}/result.json", case_id, graphical=True)
        host.wait_for_guest_case(guest, case_id, output / "exit-code")
        return _guest_result(output, 1)


def _green_badge_pixels(frame, location):
    # Console.screenshot emits unfiltered RGB PNG rows.
    if frame[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Expected a console PNG")
    offset = 8
    chunks = []
    while offset < len(frame):
        size, tag = struct.unpack_from("!I4s", frame, offset)
        payload = frame[offset + 8:offset + 8 + size]
        if tag == b"IHDR":
            width, height, depth, color, compression, filters, interlace = struct.unpack("!IIBBBBB", payload)
            if (depth, color, compression, filters, interlace) != (8, 2, 0, 0, 0):
                raise ValueError("Unexpected console PNG format")
        elif tag == b"IDAT":
            chunks.append(payload)
        offset += size + 12
    data = zlib.decompress(b"".join(chunks))
    stride = 1 + width * 3
    if len(data) != height * stride:
        raise ValueError("Unexpected console PNG size")
    x, y = round(location["x"] * width), round(location["y"] * height)
    if not (17 <= x < width - 17 and 8 <= y < height - 8):
        raise ValueError("DNS replacement badge is outside the console")
    green = 0
    for row in range(y - 8, y + 9):
        start = row * stride
        if data[start] != 0:
            raise ValueError("Expected unfiltered console PNG rows")
        for column in range(x - 17, x + 18):
            pixel = start + 1 + column * 3
            red, green_channel, blue = data[pixel:pixel + 3]
            green += green_channel - max(red, blue) >= 28
    return green


def _replacement_badge(rows):
    # Vision drops the 的 between the two Latin words, or reads it as "#9".
    titles = [row for row in rows if re.fullmatch(r"Cisco.{0,3}DNS", "".join(row["text"].split()))]
    if len(titles) != 1:
        return None
    title = titles[0]
    # Vision read the standalone badge as 替換 in both original console frames.
    matches = [
        row for row in rows
        if row["text"].strip() in {"替换", "替換"}
        and abs(row["y"] - title["y"]) < 0.025
        and row["x"] > title["x"] + 0.08
    ]
    return matches[0] if len(matches) == 1 else None


class _ShareImportConsole:
    def __init__(self, guest):
        from lifecycle_cases import _host

        self.guest = guest
        self.host = _host()

    @contextmanager
    def connect(self):
        connection, secret = self.guest.console()
        with connection:
            connection.settimeout(4)
            yield self.host.Console(connection, secret)

    def rows(self, label):
        with self.connect() as screen:
            return screen.text(str(self.host.OCR), label)

    def click(self, row):
        with self.connect() as screen:
            screen.click(round(row["x"] * screen.width), round(row["y"] * screen.height))

    def offset(self, row, *, dx=0, dy=0):
        with self.connect() as screen:
            return {"x": row["x"] + dx / screen.width, "y": row["y"] + dy / screen.height}

    def visible(self, *labels):
        for label in labels:
            items = self.rows(label)
            if items:
                return max(items, key=lambda row: row["y"])
        return None

    def wait(self, label, seconds=10):
        return self.host.await_condition(seconds, f"Guest did not display {label}", lambda: self.visible(label))

    def open_preview(self, filename, *, downloads=False):
        try:
            button = self.guest.graphical_call(f"{self.guest.inputs}/system-check", "menu-button").stdout.split()
            x, y = map(float, button)
        except (subprocess.CalledProcessError, ValueError):
            x, y = 0.767, 0.018  # Baseline position used by host.ui_test.
        menu = {"x": x, "y": y}
        footer_label = "分流直连和断线保护"
        if not self.visible(footer_label):
            self.click(menu)

        def unobstructed_footer():
            # An active proxy/exit fixture can trigger the guest's native
            # permission prompt over the open panel before import starts.
            approved = self.guest.approve_local_network_prompt()
            footer = self.visible(footer_label)
            if approved and footer is None:
                self.click(menu)
            return footer

        footer = self.host.await_condition(9, f"Guest did not display {footer_label}", unobstructed_footer)
        fallback = self.offset({"x": x, "y": footer["y"]}, dx=-224, dy=86)
        row_y = fallback["y"]
        settings = next((row for row in self.rows("设置") if abs(row["y"] - row_y) < 0.012), None)
        self.click(settings or fallback)
        self.click(self.wait("通用", 12))
        for _ in range(4):
            row = self.visible("导入…")
            if row:
                self.click(row)
                break
            with self.connect() as screen:
                screen.drag_down(screen.width - 17, screen.height * 22 // 100, screen.height * 83 // 100)
        else:
            raise RuntimeError("The Share Configuration import button was unavailable")

        open_button = lambda: self.visible("Open", "打开")
        self.host.await_condition(10, "The native Open panel did not appear", open_button)
        stem = filename.removesuffix(".toml")
        if not self.visible(stem):
            sidebar = self.visible("Downloads", "下载", "Documents", "文稿") if downloads else None
            if sidebar:
                self.click(sidebar)
            else:
                with self.connect() as screen:
                    screen.macro("<cmd-down><shift-down>g<shift-up><cmd-up><wait0.6s>~/<enter>")
        self.click(self.wait(stem, 12))
        self.click(self.host.await_condition(8, "The native Open button was unavailable", open_button))
        self.wait("导入配置", 12)

    def capture_badge(self, path):
        with self.connect() as screen:
            frame = screen.screenshot()
        if path is not None:
            path.write_bytes(frame)
        with tempfile.TemporaryDirectory(prefix="alwaysconnect-share-ocr-") as directory:
            temporary_frame = Path(directory) / "preview.png"
            temporary_frame.write_bytes(frame)
            recognized = json.loads(run_ocr((str(self.host.OCR), str(temporary_frame))))
        badge = _replacement_badge(recognized)
        return (badge, _green_badge_pixels(frame, badge)) if badge else None

    def import_button(self):
        cancel = self.visible("取消")
        return next((row for row in self.rows("导入") if cancel and abs(row["y"] - cancel["y"]) < 0.012
                     and row["x"] > cancel["x"]), None)


def case_cfg_12(guest, output):
    from lifecycle_cases import _await_file, _guest_result, _host, _observe_detached_case, _require

    case_id = "CFG-12"
    host = _host()
    ui = _ShareImportConsole(guest)
    guest.call(*guest.runner, "reopen-ui", timeout=55)
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, case_id), _observe_detached_case(guest, output, case_id):
        done = output / "exit-code"
        host.wait_for_guest_case(guest, case_id, done, ready=output / "preview-ready", timeout=55)
        ready = json.loads(_await_file(output, "preview-ready", 1).read_text())
        filename = ready["filename"]
        _require(filename == "guestshare.toml", "Unexpected multi-section share fixture")
        ui.open_preview(filename, downloads=True)
        # Keep the frame: without it a failure does not say what the sheet showed.
        badge, unchecked = host.await_condition(10, "The import sheet did not show the DNS replacement",
                                               lambda: ui.capture_badge(output / "import-sheet.png"))
        _require(unchecked == 0, "The DNS replacement started selected")
        ui.click(ui.offset(badge, dx=74))
        host.await_condition(10, "The DNS replacement did not become selected",
                             lambda: (observed := ui.capture_badge(None)) and observed[1] >= 16)
        (output / "preview-selected").touch()
        host.wait_for_guest_case(guest, case_id, done, ready=output / "tunnel-ready", timeout=115)
        _await_file(output, "tunnel-ready", 1)
        ui.click(host.await_condition(6, "The selected share could not be imported", ui.import_button))
        ui.wait("撤销", 8)
        (output / "imported").touch()
        _await_file(output, "rollback-ready", 35)
        ui.click(ui.wait("撤销", 4))
        (output / "rolled-back").touch()
        return _guest_result(output, 40)

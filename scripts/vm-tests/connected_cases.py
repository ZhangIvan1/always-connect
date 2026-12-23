"""Host side of the cases where the VPN is already up when something goes wrong."""

import time

import service_cases
from console import Console
from lifecycle_cases import HELPER, _file_absent, _guest_result, _host, _job_pid, _launch, _open_panel, _require
from protection_cases import root_observer
from quality_ui_cases import _normalize
from ui_flow_cases import FlowUI


CASES = frozenset(f"OWN-TUN-{number:02d}" for number in range(3, 22)) | {"DNS-07", "DNS-08", "DNS-09"}
FAULT_WORKER = "/private/var/root/alwaysconnect-vm-tests/faults.rb"


def _run(guest, output, case_id, *, link_fault=False, during=None):
    """during(guest, output) acts on the host side once the case is running."""
    host = _host()
    if link_fault and _file_absent(guest, FAULT_WORKER):
        host.provision_fault_worker(guest)
    with host.own_tunnel_fixture(guest, output, case_id), root_observer(guest, output, case_id):
        _launch(guest, output, case_id)
        if during is not None:
            during(guest, output)
        try:
            host.wait_for_guest_case(guest, case_id, output / "exit-code", timeout=275)
        finally:
            if link_fault:
                guest.connect(same_boot=True)
        return _guest_result(output, 5)


def case_dns_07(guest, output):
    return _run(guest, output, "DNS-07")


def case_dns_08(guest, output):
    return _run(guest, output, "DNS-08")


def case_dns_09(guest, output):
    return _run(guest, output, "DNS-09")


def case_own_tun_03(guest, output):
    return _run(guest, output, "OWN-TUN-03", link_fault=True)


def case_own_tun_04(guest, output):
    return _run(guest, output, "OWN-TUN-04")


def case_own_tun_05(guest, output):
    return _run(guest, output, "OWN-TUN-05")


def case_own_tun_06(guest, output):
    host = _host()

    def read_panel(guest, output):
        ended = output / "ended"
        host.wait_for_guest_case(guest, "OWN-TUN-06", output / "exit-code", ready=ended, timeout=220)
        _require(ended.is_file(), "The guest stopped before the App ended the VPN")
        rows = _open_panel(guest)
        host.await_condition(20, "The panel did not say why the App ended the VPN",
                             lambda: "上不了网" in "".join("".join(row["text"].split()) for row in rows()))
        (output / "panel-verified").touch()

    return _run(guest, output, "OWN-TUN-06", during=read_panel)


def case_own_tun_07(guest, output):
    return _run(guest, output, "OWN-TUN-07", link_fault=True)


def case_own_tun_08(guest, output):
    return _run(guest, output, "OWN-TUN-08")


def case_own_tun_09(guest, output):
    return _run(guest, output, "OWN-TUN-09")


def case_own_tun_10(guest, output):
    host = _host()
    services = {}

    def approve(guest, output):
        started = output / "install-started"
        host.wait_for_guest_case(guest, "OWN-TUN-10", output / "exit-code", ready=started, timeout=100)
        _require(started.is_file(), "The guest stopped before it asked for the service update")
        services["before"] = _job_pid(guest, HELPER)
        host.await_condition(35, "Installing the background service did not ask for an administrator",
                             guest.approve_helper_prompt)

    observed = _run(guest, output, "OWN-TUN-10", during=approve)
    services["after"] = _job_pid(guest, HELPER)
    _require(services["before"] and services["after"] and services["before"] != services["after"],
             "The background service was not replaced")
    return {**observed, "service_replaced": True}


def case_own_tun_11(guest, output):
    return _run(guest, output, "OWN-TUN-11")


def case_own_tun_12(guest, output):
    return _run(guest, output, "OWN-TUN-12", link_fault=True)


def case_own_tun_13(guest, output):
    return _run(guest, output, "OWN-TUN-13")


def case_own_tun_14(guest, output):
    return _run(guest, output, "OWN-TUN-14", link_fault=True)


def case_own_tun_15(guest, output):
    return _run(guest, output, "OWN-TUN-15", link_fault=True)


def case_own_tun_16(guest, output):
    host = _host()

    def bubble():
        connection, secret = guest.console()
        with connection:
            rows = Console(connection, secret).text(str(host.OCR))
        return "手机上批准" in "".join("".join(row["text"].split()) for row in rows)

    def reached(name, timeout):
        marker = output / name
        host.wait_for_guest_case(guest, "OWN-TUN-16", output / "exit-code", ready=marker, timeout=timeout)
        _require(marker.is_file(), f"The guest stopped before {name}")

    def watch(guest, output):
        reached("waiting-for-phone", 140)
        host.await_condition(20, "No bubble asked to approve the login on the phone", bubble)
        (output / "bubble-seen").touch()
        reached("approved", 60)
        host.await_condition(20, "The bubble stayed after the login was approved", lambda: not bubble())
        (output / "bubble-gone").touch()
        reached("no-phone-needed", 60)
        (output / "watching").touch()
        while not (output / "connected-without-phone").is_file():
            _require(not (output / "exit-code").is_file(), "The guest stopped before the second login")
            _require(not bubble(), "A login that needed no phone showed the approval bubble")
        _require(not bubble(), "A login that needed no phone showed the approval bubble")
        (output / "no-bubble").touch()

    return _run(guest, output, "OWN-TUN-16", during=watch)


def case_own_tun_17(guest, output):
    return _run(guest, output, "OWN-TUN-17")


def case_own_tun_19(guest, output):
    return _run(guest, output, "OWN-TUN-19")


def case_own_tun_18(guest, output):
    host = _host()
    source, version = service_cases._next_signed_bundle(guest, service_cases._version(guest))

    def update(guest, output):
        ready = output / "update-ready"
        host.wait_for_guest_case(guest, "OWN-TUN-18", output / "exit-code", ready=ready, timeout=120)
        _require(ready.is_file(), "The guest stopped before the new version was installed")
        previous = _job_pid(guest, HELPER)
        service_cases._bundle_installer(guest, source, version)
        guest.open_app()
        host.await_condition(45, "The new version did not ask to update the background service",
                             guest.approve_helper_prompt)
        (output / "approved").touch()
        host.await_condition(40, "The background service was not replaced",
                             lambda: _job_pid(guest, HELPER) not in (None, previous))

    observed = _run(guest, output, "OWN-TUN-18", during=update)
    _require(service_cases._version(guest) == version, "The new version was not the one that connected")
    return observed


class Questions:
    """Answers the gateway's questions on the screen, as the user would."""

    def __init__(self, guest, output, case_id):
        self.ui = FlowUI(guest, output)
        self.guest, self.output, self.case_id = guest, output, case_id

    def reached(self, name, timeout=140):
        marker = self.output / name
        _host().wait_for_guest_case(self.guest, self.case_id, self.output / "exit-code", ready=marker, timeout=timeout)
        _require(marker.is_file(), f"The guest stopped before {name}")

    def says(self, *words, seconds=20):
        self.ui.expect(f"The screen did not show {words}", lambda rows: all(
            _normalize(word) in "".join(_normalize(row["text"]) for row in rows) for word in words), seconds=seconds)

    def bubble_gone(self):
        self.ui.expect("The question stayed on the screen", lambda rows: not any(
            "需要输入验证码" in _normalize(row["text"]) for row in rows), seconds=20)

    def answer(self, number, words, text, *, panel=False, button=False):
        self.reached(f"question-{number}")
        if panel:
            self.ui.panel()
        self.says("需要输入验证码", *words)
        self.ui.shot(f"question-{number}")
        field = self.ui.expect("The field for the code was not visible", lambda rows: next(
            (row for row in rows if "验证码或选项" in _normalize(row["text"])), None))
        if not panel:
            # The panel puts the cursor in the field itself. The bubble must
            # not take the keyboard from another program, so click it there.
            self.ui.point(field["x"], field["y"])
            time.sleep(0.5)  # A key sent before the field has the cursor is lost.
        self.ui.keys(text if button else f"{text}<enter>")
        if button:
            time.sleep(0.5)
            self.ui.shot(f"typed-{number}")
            # Vision misses the white label on the button. It ends the field's
            # row: 218 points right of the placeholder's middle, on a 2x screen.
            self.ui.point(field["x"] + 436 / 2048, field["y"])
        (self.output / f"answered-{number}").touch()


def case_own_tun_20(guest, output):
    screen = Questions(guest, output, "OWN-TUN-20")

    def watch(guest, output):
        screen.answer(1, ("动态口令", "六位验证码"), "135790")
        screen.reached("refused", 60)
        screen.bubble_gone()
        screen.ui.panel()
        screen.says("二次验证没有通过")
        screen.ui.shot("refused")
        (output / "refusal-seen").touch()
        screen.answer(2, ("动态口令", "六位验证码"), "246810", panel=True)
        screen.reached("connected", 60)
        screen.bubble_gone()
        screen.ui.shot("connected")
        (output / "question-gone").touch()

    return _run(guest, output, "OWN-TUN-20", during=watch)


def case_own_tun_21(guest, output):
    screen = Questions(guest, output, "OWN-TUN-21")

    def watch(guest, output):
        screen.answer(1, ("Push to phone", "Text message"), "2", button=True)
        screen.answer(2, ("code from the text message",), "246810")
        screen.answer(3, ("Push to phone", "Text message"), "1")
        screen.reached("phone-chosen", 60)
        screen.says("已提交，等网关确认", "手机有请求就批准")
        screen.ui.shot("phone-chosen")
        (output / "phone-bubble").touch()
        screen.answer(4, ("Second Password",), "246810")

    return _run(guest, output, "OWN-TUN-21", during=watch)

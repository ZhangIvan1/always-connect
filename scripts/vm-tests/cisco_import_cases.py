"""Importing servers from Cisco Secure Client's own files (DESIGN §38)."""

import json

from lifecycle_cases import _file_absent, _require


ROOT = "/opt/cisco"
PROFILE = f"{ROOT}/secureclient/vpn/profile/vm-fixture.xml"
PREFERENCES = f"{ROOT}/secureclient/vpn/.anyconnect_global"


def _profile(entries):
    hosts = "".join(f"<HostEntry><HostName>{name}</HostName><HostAddress>{address}</HostAddress></HostEntry>"
                    for name, address in entries)
    return f'<?xml version="1.0" encoding="UTF-8"?><AnyConnectProfile><ServerList>{hosts}</ServerList></AnyConnectProfile>\n'


def case_cimp_03(guest, _output):
    """Profiles appear and change, and the server list follows. Once they are gone the list stays as it was."""
    def ask(*arguments):
        reply = json.loads(guest.call(guest.cli, "--json", *arguments, capture_output=True, timeout=12).stdout)
        _require(reply["ok"] is True, f"{' '.join(arguments[:2])} failed")
        return reply["result"]

    def write(path, text):
        guest.root("/bin/sh", "-c", 'umask 022; /bin/mkdir -p "${1%/*}" && printf "%s" "$2" > "$1"', "sh", path, text)

    def addresses():
        return {row["name"]: row["address"] for row in ask("config", "get", "cisco.server")["value"]}

    def sync(**expected):
        counts = ask("server", "sync")
        _require({key: counts[key] for key in expected} == expected, f"Import counts were {counts}, expected {expected}")
        return expected

    _require(_file_absent(guest, ROOT), "The guest already has Cisco files")
    own = {"name": "VM own server", "address": "vm-own.example"}
    ask("config", "set", "cisco.server", json.dumps([own]))
    before = {own["name"]: own["address"]}
    observed = {}
    try:
        write(PREFERENCES, '<?xml version="1.0" encoding="UTF-8"?><AnyConnectPreferences>'
                           "<DefaultHostName>VPN-B</DefaultHostName></AnyConnectPreferences>\n")
        write(PROFILE, _profile((("VPN-A", "vpn-a.example"), ("VPN-B", "vpn-b.example"))))
        observed["first"] = sync(found=2, added=2, updated=0, detached=0)
        _require(addresses() == {**before, "VPN-A": "vpn-a.example", "VPN-B": "vpn-b.example"},
                 "The two imported servers were not saved with their addresses")
        observed["unchanged"] = sync(found=2, added=0, updated=0, detached=0)

        write(PROFILE, _profile((("VPN-A", "vpn-a2.example"), ("VPN-B", "vpn-b.example"))))
        observed["changed"] = sync(found=2, added=0, updated=1, detached=0)
        _require(addresses()["VPN-A"] == "vpn-a2.example", "The new address was not taken over")

        guest.root("/bin/rm", "-rf", ROOT)
        observed["removed"] = sync(found=0, added=0, updated=0, detached=0)
        _require(addresses() == {**before, "VPN-A": "vpn-a2.example", "VPN-B": "vpn-b.example"},
                 "Uninstalling Cisco lost an imported server or its address")
        return observed
    finally:
        guest.root("/bin/rm", "-rf", ROOT)

from datetime import datetime

import check
from settings import settings


settings.router_lan_interface = "br0"
settings.router_wan_interface = "eth0"
settings.dns_bypass_ok_macs = ["AA:AA:AA:AA:AA:AA"]
settings.proxyware_domains = ["honeygain.com"]

ROUTER_OUTPUT = """1 aa:bb:cc:dd:ee:01 192.168.50.9 phone 01:aa
@@
<Phone>AA:BB:CC:DD:EE:01>0
@@
IP address       HW type     Flags       HW address            Mask     Device
192.168.50.9     0x1         0x2         aa:bb:cc:dd:ee:01     *        br0
192.168.50.20    0x1         0x0         aa:bb:cc:dd:ee:02     *        br0
80.235.48.1      0x1         0x2         aa:bb:cc:dd:ee:03     *        br101
@@
upnp_enable=abc
sshd_authkeys=def
@@
firmver=3.0.0.4
webs_state_flag=0
@@
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 1000 10 0 0 0 0 0 0 200 5 0 0 0 0 0 0
"""


def test_parse_router_check():
    r = check.parse_router_check(ROUTER_OUTPUT)
    assert r["lan"] == {"192.168.50.9": "AA:BB:CC:DD:EE:01"}, r["lan"]
    assert r["settings"] == {"upnp_enable": "abc", "sshd_authkeys": "def"}
    assert r["firmware"]["webs_state_flag"] == "0"
    assert (r["wan_rx"], r["wan_tx"]) == (1000, 200)


def test_old_router_command_fails():
    try:
        check.parse_router_check("a\n@@\nb\n@@\nc\n")
    except RuntimeError as e:
        assert "sections" in str(e)
    else:
        raise AssertionError("expected RuntimeError")


def test_changed_settings():
    assert check.changed_settings(None, {"upnp_enable": "x"}) == []
    assert check.changed_settings({"upnp_enable": "x"}, {"upnp_enable": "x"}) == []
    assert check.changed_settings({"upnp_enable": "x"}, {"upnp_enable": "y"}) == ["Router setting changed: UPnP (upnp_enable)"]


def test_wan_usage_counts_reboot():
    samples = [["2026-12-20T10:00", 100, 10], ["2026-12-20T11:00", 300, 30], ["2026-12-20T12:00", 50, 5]]
    rx, tx, _ = check.wan_usage(samples, "2026-12-20T00:00")
    assert (rx, tx) == (250, 25), (rx, tx)
    assert check.wan_usage(samples, "2026-12-20T11:30")[:2] == (50, 5)


def test_proxyware_hits_match_by_label():
    queries = [
        {"question": {"name": "api.honeygain.com"}, "client": "192.168.50.9"},
        {"question": {"name": "honeygain.com.evil.top"}, "client": "192.168.50.9"},
    ]
    assert check.proxyware_hits(queries, {"192.168.50.9": "phone"}) == ["Proxyware domain api.honeygain.com queried 1 times by phone"]


def test_dns_bypassers():
    state = {
        "dns_seen": {"192.168.50.9": "2026-12-22"},
        "lan_seen": {
            "192.168.50.9": {"mac": "M1", "last": "2026-12-22"},
            "192.168.50.20": {"mac": "M2", "last": "2026-12-22"},
            "192.168.50.30": {"mac": "AA:AA:AA:AA:AA:AA", "last": "2026-12-22"},
            "192.168.50.40": {"mac": "M4", "last": "2026-12-01"},
        },
    }
    assert check.dns_bypassers(state, "2026-12-16", {}) == ["192.168.50.20 (192.168.50.20, M2)"]


def test_format_report():
    subject, body = check.format_report([("A", [], ["info"]), ("B", ["bad"], [])], datetime(2026, 12, 27))
    assert subject == "Home network weekly: 1 to check (27.12.2026)"
    assert "[OK] A" in body and "[CHECK] B" in body and "[CHECK] bad" in body


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")

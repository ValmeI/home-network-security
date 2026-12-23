"""Network safety checks that only report, never block.

hourly: router settings changes and proxyware DNS queries, one log line for monit; also records what the weekly report needs.
weekly: mails a summary of every check.
"""

import itertools
import json
import smtplib
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

from loguru import logger

from adguard_api import _call, _parse_time
from network_analyzer import is_covered
from router import SECTION, WATCHED_SETTINGS, parse_router_output, read_router
from settings import settings


ALERT = "NETWORK CHECK ALERT"
OK = "NETWORK CHECK OK"
FAILED = "NETWORK CHECK FAILED"
GIB = 1024**3
ROUTER_SECTIONS = 6
ARP_COMPLETE = "0x2"
NETDEV_TX_BYTES = 8  # field index after "iface:" in /proc/net/dev
FIRMWARE_UPDATE_FLAGS = {"1", "2"}
SSH_FAILURE_MARKERS = ("Failed password", "Failed publickey", "Invalid user")
LOOPBACK_PREFIXES = ("127.", "[::1]", "[::ffff:127.")
EPHEMERAL_PORT_RANGE = Path("/proc/sys/net/ipv4/ip_local_port_range")
DATE = "%d.%m.%Y %H:%M"


def parse_router_check(output: str) -> dict:
    """LAN devices in the ARP table now, setting hashes, firmware values and WAN byte counters from the router's output"""
    sections = output.split(SECTION)
    if len(sections) != ROUTER_SECTIONS:
        raise RuntimeError(
            f"Router returned {len(sections)} sections, expected {ROUTER_SECTIONS}: put router.COMMAND in the agent key's line on the router (README)"
        )
    _, _, arp, hashes, firmware, netdev = sections
    lan = {}
    for line in arp.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6 and parts[2] == ARP_COMPLETE and parts[5] == settings.router_lan_interface:
            lan[parts[0]] = parts[3].upper()
    wan = next(line for line in netdev.splitlines() if line.strip().startswith(f"{settings.router_wan_interface}:"))
    counters = wan.split(":", 1)[1].split()
    return {
        "lan": lan,
        "settings": dict(line.split("=", 1) for line in hashes.splitlines() if "=" in line),
        "firmware": dict(line.split("=", 1) for line in firmware.splitlines() if "=" in line),
        "wan_rx": int(counters[0]),
        "wan_tx": int(counters[NETDEV_TX_BYTES]),
    }


def changed_settings(old: dict | None, new: dict) -> list[str]:
    """Problems for settings whose hash differs from the last run; the first run only records them"""
    if old is None:
        return []
    return [f"Router setting changed: {WATCHED_SETTINGS.get(key, key)} ({key})" for key in sorted(new) if old.get(key) != new[key]]


def fetch_queries_since(since: datetime) -> list[dict]:
    """AdGuard querylog rows newer than since, newest first, paging back with older_than"""
    params: dict = {"limit": settings.adguard_query_limit}
    rows: list[dict] = []
    while True:
        page = _call("get", settings.adguard_querylog, params=params)
        assert page is not None, "AdGuard GET returns JSON"
        fresh = [row for row in page["data"] if _parse_time(row["time"]) > since]
        rows += fresh
        if len(fresh) < len(page["data"]) or not page["oldest"]:
            return rows
        params["older_than"] = page["oldest"]


def proxyware_hits(queries: list[dict], labels: dict[str, str]) -> list[str]:
    hits = Counter((q["question"]["name"], q["client"]) for q in queries if is_covered(q["question"]["name"], settings.proxyware_domains))
    return [f"Proxyware domain {domain} queried {count} times by {labels.get(ip, ip)}" for (domain, ip), count in hits.most_common()]


def wan_usage(samples: list[list], since: str) -> tuple[int, int, float]:
    """(download bytes, upload bytes, largest upload GiB in one hour) from hourly counter samples; a counter that went down means the router rebooted"""
    rx = tx = 0
    peak = 0.0
    for (t0, rx0, tx0), (t1, rx1, tx1) in itertools.pairwise(samples):
        if t1 <= since:
            continue
        drx = rx1 - rx0 if rx1 >= rx0 else rx1
        dtx = tx1 - tx0 if tx1 >= tx0 else tx1
        hours = max((datetime.fromisoformat(t1) - datetime.fromisoformat(t0)).total_seconds() / 3600, 1)
        rx, tx, peak = rx + drx, tx + dtx, max(peak, dtx / GIB / hours)
    return rx, tx, peak


def dns_bypassers(state: dict, since: str, labels: dict[str, str]) -> list[str]:
    """LAN devices the router saw this week that sent no DNS query to AdGuard this week"""
    seen_dns = {ip for ip, last in state["dns_seen"].items() if last > since}
    return [
        f"{labels.get(ip, ip)} ({ip}, {info['mac']})"
        for ip, info in sorted(state["lan_seen"].items())
        if info["last"] > since and ip not in seen_dns and info["mac"] not in settings.dns_bypass_ok_macs
    ]


def listening_ports() -> set[str]:
    """Non-loopback listening ports, without the kernel's ephemeral range: those change on every restart (RPC, Tailscale, clients)"""
    low, high = map(int, EPHEMERAL_PORT_RANGE.read_text().split())
    out = subprocess.run(["ss", "-Htlnu"], capture_output=True, text=True, check=True).stdout
    ports = set()
    for line in out.splitlines():
        proto, *_, local = line.split()[:5]
        address, port = local.rsplit(":", 1)
        if not address.startswith(LOOPBACK_PREFIXES) and not low <= int(port) <= high:
            ports.add(f"{proto}/{port}")
    return ports


def ssh_failures() -> Counter:
    """Failed SSH logins on the homelab in the window, per line text without the PID part"""
    out = subprocess.run(
        ["journalctl", "-u", "ssh", "--since", f"-{settings.check_window_days}d", "--no-pager", "-o", "cat"], capture_output=True, text=True, check=True
    ).stdout
    return Counter(line.split(" port ")[0] for line in out.splitlines() if line.startswith(SSH_FAILURE_MARKERS))


def tailscale_devices() -> set[str]:
    status = json.loads(subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, check=True).stdout)
    return {f"{peer['HostName']} ({peer['OS']})" for peer in status["Peer"].values()}


def load_state() -> dict:
    path = Path(settings.check_state_file)
    state = json.loads(path.read_text()) if path.exists() else {}
    for key in ("dns_seen", "lan_seen"):
        state.setdefault(key, {})
    for key in ("wan_samples", "events"):
        state.setdefault(key, [])
    return state


def save_state(state: dict, now: datetime) -> None:
    keep = (now - timedelta(days=settings.check_window_days + 1)).isoformat()
    state["wan_samples"] = [s for s in state["wan_samples"] if s[0] > keep]
    state["events"] = [e for e in state["events"] if e[0] > keep]
    path = Path(settings.check_state_file)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(path)


def hourly(state: dict, now: datetime) -> list[str]:
    raw = read_router()
    router, labels = parse_router_check(raw), {ip: d["label"] for ip, d in parse_router_output(raw).items()}
    since = datetime.fromisoformat(state["last_hourly"]) if "last_hourly" in state else now - timedelta(hours=1)
    queries = fetch_queries_since(since)
    problems = changed_settings(state.get("router_settings"), router["settings"]) + proxyware_hits(queries, labels)

    stamp = now.isoformat()
    state["router_settings"] = router["settings"]
    for q in queries:
        state["dns_seen"][q["client"]] = stamp
    for ip, mac in router["lan"].items():
        state["lan_seen"][ip] = {"mac": mac, "last": stamp}
    state["wan_samples"].append([stamp, router["wan_rx"], router["wan_tx"]])
    state["events"] += [[stamp, p] for p in problems]
    state["last_hourly"] = stamp
    logger.info(f"{len(queries)} DNS queries, {len(router['lan'])} LAN devices, {len(router['settings'])} router settings checked")
    return problems


def weekly_sections(state: dict, now: datetime) -> list[tuple[str, list[str], list[str]]]:
    """(title, problems, info lines) per check"""
    since = (now - timedelta(days=settings.check_window_days)).isoformat()
    raw = read_router()
    router, labels = parse_router_check(raw), {ip: d["label"] for ip, d in parse_router_output(raw).items()}
    events = [f"{datetime.fromisoformat(t):{DATE}} {text}" for t, text in state["events"] if t > since]

    rx, tx, peak = wan_usage(state["wan_samples"], since)
    ratio = tx / rx if rx else 0
    wan_problems = [f"Upload is {ratio:.0%} of download (limit {settings.wan_upload_ratio_max:.0%})"] if ratio > settings.wan_upload_ratio_max else []
    wan_problems += (
        [f"Largest upload in one hour {peak:.1f} GiB (limit {settings.wan_upload_hour_max_gb} GiB)"] if peak > settings.wan_upload_hour_max_gb else []
    )

    ports, known_ports = listening_ports(), set(state.get("ports", []))
    new_ports = sorted(ports - known_ports) if known_ports else []
    state["ports"] = sorted(ports)

    failures = ssh_failures()
    ssh_problems = [f"{sum(failures.values())} failed SSH logins (limit {settings.ssh_failed_max})"] if sum(failures.values()) > settings.ssh_failed_max else []

    devices, known_devices = tailscale_devices(), set(state.get("tailscale", []))
    new_devices = sorted(devices - known_devices) if known_devices else []
    state["tailscale"] = sorted(devices)

    fw = router["firmware"]
    version = f"{fw['firmver']}.{fw['buildno']}_{fw['extendno']}"
    fw_problems = [f"New router firmware: {fw['webs_state_info']} (now {version})"] if fw["webs_state_flag"] in FIRMWARE_UPDATE_FLAGS else []

    return [
        (
            "Router settings and proxyware DNS (hourly)",
            events,
            [f"{len(WATCHED_SETTINGS)} router settings and {len(settings.proxyware_domains)} proxyware domains watched"],
        ),
        (
            "Devices that skip AdGuard DNS",
            dns_bypassers(state, since, labels),
            [f"{sum(1 for i in state['lan_seen'].values() if i['last'] > since)} LAN devices seen this week"],
        ),
        (
            "Internet traffic",
            wan_problems,
            [f"Download {rx / GIB:.1f} GiB, upload {tx / GIB:.1f} GiB ({ratio:.0%}), largest upload in one hour {peak:.1f} GiB"],
        ),
        ("Homelab open ports", [f"New listening port: {p}" for p in new_ports], [f"{len(ports)} ports listen: {', '.join(sorted(ports))}"]),
        ("Homelab SSH logins", ssh_problems, [f"{n}x {text}" for text, n in failures.most_common(5)] or ["No failed SSH logins"]),
        ("Tailscale devices", [f"New Tailscale device: {d}" for d in new_devices], [f"{len(devices)} devices"]),
        ("Router firmware", fw_problems, [f"Version {version}"]),
    ]


def format_report(sections: list[tuple[str, list[str], list[str]]], now: datetime) -> tuple[str, str]:
    count = sum(len(problems) for _, problems, _ in sections)
    subject = f"Home network weekly: {'all OK' if not count else f'{count} to check'} ({now:%d.%m.%Y})"
    lines = []
    for title, problems, info in sections:
        lines.append(f"{'[CHECK]' if problems else '[OK]'} {title}")
        lines += [f"   [CHECK] {p}" for p in problems] + [f"   {i}" for i in info] + [""]
    return subject, "\n".join(lines)


def send_mail(subject: str, body: str) -> None:
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = subject, settings.smtp_user, settings.mail_to
    message.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.router_timeout * 3) as smtp:
        smtp.starttls()
        smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(message)


def main(mode: str) -> None:
    logger.remove()
    logger.add(sys.stderr, format="{time:DD.MM.YYYY HH:mm} {message}")
    now = datetime.now().astimezone()
    state = load_state()
    try:
        if mode == "hourly":
            problems = hourly(state, now)
            logger.info(f"{ALERT}: {'; '.join(problems)}" if problems else f"{OK}: no router setting changes, no proxyware DNS")
        elif mode == "weekly":
            subject, body = format_report(weekly_sections(state, now), now)
            send_mail(subject, body)
            logger.info(f"{body}\n{subject}")
        else:
            raise SystemExit(f"Unknown mode {mode!r}: use hourly or weekly")
    except Exception as e:
        logger.exception(f"{FAILED}: {type(e).__name__}: {e}")
        raise
    save_state(state, now)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "")

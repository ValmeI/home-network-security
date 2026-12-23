import re
import shlex
import subprocess

from loguru import logger

from settings import settings


# Router settings that change what the internet can reach or where DNS goes; check.py alerts when one changes.
# Only an md5 of each value leaves the router, so keys and rules never land in logs or mail.
WATCHED_SETTINGS = {
    "upnp_enable": "UPnP",
    "vts_enable_x": "port forwarding on/off",
    "vts_rulelist": "port forwarding rules",
    "dmz_ip": "DMZ host",
    "misc_http_x": "web admin from the internet",
    "sshd_enable": "router SSH",
    "sshd_authkeys": "router SSH keys",
    "telnetd_enable": "router telnet",
    "fw_enable_x": "firewall",
    "dhcp_dns1_x": "DNS server given to LAN devices",
    "dhcp_dns2_x": "second DNS server given to LAN devices",
    "wan0_dnsenable_x": "WAN DNS automatic",
    "wan0_dns1_x": "WAN DNS server 1",
    "wan0_dns2_x": "WAN DNS server 2",
    "ddns_enable_x": "DDNS",
    "wgs_enable": "WireGuard VPN server",
    "pptpd_enable": "PPTP VPN server",
    "wps_enable": "WPS",
}
FIRMWARE_KEYS = ("firmver", "buildno", "extendno", "webs_state_flag", "webs_state_info")
SECTION = "@@\n"
# Fixed and read-only. Sections, split by @@: DHCP leases, user-set nicknames, ARP table (devices with static IPs),
# md5 of each watched setting, firmware version and update state, interface byte counters.
# The router's authorized_keys line for the agent key must hold this exact command: `uv run python -c "import router; print(router.COMMAND)"`
COMMAND = (
    "cat /var/lib/misc/dnsmasq.leases; echo @@; nvram get custom_clientlist; echo @@; cat /proc/net/arp; echo @@; "
    f"for k in {' '.join(WATCHED_SETTINGS)}; do echo $k=$(nvram get $k | md5sum | cut -c1-32); done; echo @@; "
    f"for k in {' '.join(FIRMWARE_KEYS)}; do echo $k=$(nvram get $k); done; echo @@; cat /proc/net/dev"
)


def _label(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24]


def parse_router_output(output: str) -> dict[str, dict]:
    """IP -> {label}: the router nickname if set, else the DHCP hostname; devices with neither stay unnamed"""
    leases, nicknames_raw, arp = output.split(SECTION)[:3]
    nicknames = {}
    for entry in nicknames_raw.strip().split("<"):
        fields = entry.split(">")
        if len(fields) >= 2 and fields[0]:
            nicknames[fields[1].upper()] = fields[0]
    ip_mac, hostnames = {}, {}
    for line in leases.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            ip_mac[parts[2]] = parts[1].upper()
            if parts[3] != "*":
                hostnames[parts[2]] = parts[3]
    for line in arp.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
            ip_mac.setdefault(parts[0], parts[3].upper())
    devices = {}
    for ip, mac in ip_mac.items():
        name = nicknames.get(mac) or hostnames.get(ip)
        if name:
            devices[ip] = {"label": _label(name)}
    return devices


def read_router() -> str:
    """Run COMMAND on the router over SSH, through the jump host's own router login when one is set; any failure raises, nothing is retried"""
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={settings.router_timeout}"]
    on_router = [*ssh, settings.router_ssh_host, COMMAND]
    command = [*ssh, settings.router_ssh_jump, shlex.join(on_router)] if settings.router_ssh_jump else on_router
    result = subprocess.run(command, capture_output=True, text=True, timeout=settings.router_timeout * 3, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"Router SSH failed (exit {result.returncode}): {result.stderr.strip()[:200]}")
    return result.stdout


def get_router_devices() -> dict[str, dict]:
    """Device labels for the LLM, from the router's client data"""
    devices = parse_router_output(read_router())
    logger.info(f"Router: {len(devices)} devices named")
    return devices

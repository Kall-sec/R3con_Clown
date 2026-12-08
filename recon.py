#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║          R3CON CLOWN v3.0  —  by Kall-sec                    ║
║          Educational / Authorized Use Only                   ║
╚══════════════════════════════════════════════════════════════╝
"""

import argparse
import asyncio
import datetime
import html
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import dns.query
    import dns.resolver
    import dns.reversename
    import dns.zone
    import requests
    import urllib3
    import whois
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
    from rich.rule import Rule
    from rich.table import Table
    from rich.tree import Tree
except ImportError as e:
    print(f"[!] Missing dependency: {e.name}")
    print("[*] Install requirements with:  pip install -r requirements.txt")
    sys.exit(1)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VERSION = "3.1"
USER_AGENT = f"R3conClown/{VERSION}"
console = Console()

ALL_MODULES = ["dns", "whois", "ports", "subs", "http", "ssl", "email", "geo"]
DOMAIN_ONLY = {"whois", "subs", "email"}   # IP target par ye skip honge


# ══════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════
def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve(host):
    """Host ka pehla IPv4 address, warna None."""
    try:
        return socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError):
        return None


def clean_target(raw):
    """'https://Example.com:8443/path' -> ('example.com', 8443)"""
    t = raw.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/")[0].split("?")[0].strip("[]")
    port = None
    if not is_ip(t) and t.count(":") == 1:      # example.com:8080
        t, p = t.split(":")
        port = int(p) if p.isdigit() else None
    return t.rstrip("."), port


def parse_ports(spec):
    """'1-1024', '22,80,443', 'top' (common ports), 'all' / '-' (1-65535), ya mix."""
    ports = set()
    for part in spec.replace(" ", "").lower().split(","):
        if not part:
            continue
        if part == "top":
            ports.update(TOP_PORTS)
            continue
        if part in ("all", "-"):
            ports.update(range(1, 65536))
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def section(title, color):
    console.print()
    console.print(Rule(f"[bold {color}]{title}[/bold {color}]", style=color))


# ══════════════════════════════════════════════════════════════
#  BANNER
# ══════════════════════════════════════════════════════════════
def print_banner():
    console.print(r"""[bold cyan]
 ██████╗ ██████╗  ██████╗ ██████╗ ███╗   ██╗     ██████╗██╗      ██████╗ ██╗    ██╗███╗   ██╗
 ██╔══██╗╚════██╗██╔════╝██╔═══██╗████╗  ██║    ██╔════╝██║     ██╔═══██╗██║    ██║████╗  ██║
 ██████╔╝ █████╔╝██║     ██║   ██║██╔██╗ ██║    ██║     ██║     ██║   ██║██║ █╗ ██║██╔██╗ ██║
 ██╔══██╗ ╚═══██╗██║     ██║   ██║██║╚██╗██║    ██║     ██║     ██║   ██║██║███╗██║██║╚██╗██║
 ██║  ██║██████╔╝╚██████╗╚██████╔╝██║ ╚████║    ╚██████╗███████╗╚██████╔╝╚███╔███╔╝██║ ╚████║
 ╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝     ╚═════╝╚══════╝ ╚═════╝  ╚══╝╚══╝ ╚═╝  ╚═══╝
[/bold cyan]""")
    console.print(Panel(
        "[bold italic white]✵Author✵>>> Kall-sec[/bold italic white]\n"
        f"[bold yellow]R3con Clown v{VERSION} — Advanced Reconnaissance Tool[/bold yellow]\n"
        "[dim]For educational and authorized penetration testing only[/dim]\n"
        "[dim] ( う-´)づ︻╦̵̵̿╤── '(˚☐˚”)' [/dim]\n"
        f"[dim]Started: {datetime.datetime.now():%Y-%m-%d %H:%M:%S}[/dim]",
        border_style="cyan", expand=False,
    ))


# ══════════════════════════════════════════════════════════════
#  1. DNS ENUMERATION (+ reverse DNS + zone transfer test)
# ══════════════════════════════════════════════════════════════
class DNSEnumerator:
    RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]

    def __init__(self, target, ip):
        self.target = target
        self.ip = ip

    @staticmethod
    def query(name, rtype):
        try:
            return [str(r) for r in dns.resolver.resolve(name, rtype, lifetime=5)]
        except Exception:
            return []

    def reverse(self):
        try:
            rev = dns.reversename.from_address(self.ip)
            return [str(r) for r in dns.resolver.resolve(rev, "PTR", lifetime=5)]
        except Exception:
            return []

    def zone_transfer(self, nameservers):
        """Har NS par AXFR try karo. Success = serious misconfiguration."""
        vulnerable = {}
        for ns in nameservers:
            ns = ns.rstrip(".")
            ns_ip = resolve(ns)
            if not ns_ip:
                continue
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns_ip, self.target, lifetime=8))
                vulnerable[ns] = sorted(str(n) for n in z.nodes.keys())
            except Exception:
                pass
        return vulnerable

    def run(self):
        section("DNS Enumeration", "cyan")
        results = {}
        table = Table(title=f"DNS Records — {self.target}", box=box.ROUNDED,
                      border_style="cyan", header_style="bold cyan")
        table.add_column("Type", style="bold yellow", width=8)
        table.add_column("Values", style="white")

        if is_ip(self.target):
            ptr = self.reverse()
            results["PTR"] = ptr
            for v in ptr:
                table.add_row("PTR", v)
        else:
            with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                          transient=True, console=console) as prog:
                task = prog.add_task("Querying DNS records...", total=len(self.RECORD_TYPES))
                for rtype in self.RECORD_TYPES:
                    results[rtype] = self.query(self.target, rtype)
                    prog.advance(task)
            results["PTR"] = self.reverse() if self.ip else []
            for rtype, vals in results.items():
                if vals:
                    table.add_row(rtype, "\n".join(vals))

        console.print(table if table.row_count else "[yellow]No DNS records found.[/yellow]")

        if results.get("NS"):
            axfr = self.zone_transfer(results["NS"])
            results["zone_transfer"] = axfr
            if axfr:
                for ns, names in axfr.items():
                    console.print(f"[bold red]⚠ Zone transfer ALLOWED on {ns} "
                                  f"({len(names)} records leaked)[/bold red]")
            else:
                console.print("[green]✓ Zone transfer (AXFR) refused by all nameservers[/green]")
        return results


# ══════════════════════════════════════════════════════════════
#  2. WHOIS LOOKUP
# ══════════════════════════════════════════════════════════════
class WhoisLookup:
    def __init__(self, target):
        self.target = target

    def run(self):
        section("WHOIS Information", "magenta")
        try:
            w = whois.whois(self.target)
        except Exception as e:
            console.print(f"[red]WHOIS failed: {e}[/red]")
            return {}

        fields = {
            "Domain Name": w.get("domain_name"), "Registrar": w.get("registrar"),
            "Created": w.get("creation_date"), "Expires": w.get("expiration_date"),
            "Updated": w.get("updated_date"), "Status": w.get("status"),
            "Name Servers": w.get("name_servers"), "Registrant Org": w.get("org"),
            "Country": w.get("country"), "Emails": w.get("emails"),
            "DNSSEC": w.get("dnssec"),
        }
        table = Table(title=f"WHOIS — {self.target}", box=box.ROUNDED,
                      border_style="magenta", header_style="bold magenta")
        table.add_column("Field", style="bold yellow", width=16)
        table.add_column("Value", style="white")

        clean = {}
        for key, val in fields.items():
            if isinstance(val, (list, tuple, set)):
                # duplicates hatao (case-insensitive), order same rakho
                seen, items = set(), []
                for v in val:
                    s = str(v).strip()
                    if s and s.lower() not in seen:
                        seen.add(s.lower())
                        items.append(s)
                val = "\n".join(items)
            elif val is not None:
                val = str(val).strip()
            if val:
                clean[key] = val
                table.add_row(key, val)

        console.print(table if clean else "[yellow]No WHOIS data returned.[/yellow]")
        return clean


# ══════════════════════════════════════════════════════════════
#  3. PORT SCANNER (asyncio — fast, + service probes, + nmap -sV)
# ══════════════════════════════════════════════════════════════
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-Sub",
    636: "LDAPS", 873: "Rsync", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 1883: "MQTT", 2049: "NFS", 2375: "Docker API", 2376: "Docker TLS",
    2379: "etcd", 3000: "HTTP-Dev", 3306: "MySQL", 3389: "RDP", 5000: "HTTP-Dev",
    5432: "PostgreSQL", 5601: "Kibana", 5672: "RabbitMQ", 5900: "VNC",
    5984: "CouchDB", 5985: "WinRM", 5986: "WinRM-TLS", 6379: "Redis",
    6443: "Kubernetes API", 7001: "WebLogic", 8000: "HTTP-Alt", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9000: "HTTP-Alt", 9090: "HTTP-Alt",
    9200: "Elasticsearch", 9418: "Git", 10250: "Kubelet", 11211: "Memcached",
    15672: "RabbitMQ Admin", 27017: "MongoDB",
}
# Internet par sabse zyada milne wale ports (1024 ke upar wale bhi)
TOP_PORTS = sorted({
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
    587, 593, 636, 873, 990, 993, 995, 1080, 1099, 1194, 1433, 1521, 1723, 1883,
    2049, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2375, 2376, 2379, 3000, 3001,
    3128, 3268, 3306, 3389, 3690, 4000, 4443, 4444, 4848, 5000, 5001, 5005, 5432,
    5601, 5672, 5800, 5900, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7001, 7002,
    7070, 7443, 7474, 8000, 8001, 8008, 8009, 8010, 8069, 8080, 8081, 8082, 8083,
    8086, 8088, 8089, 8090, 8161, 8181, 8200, 8443, 8500, 8834, 8880, 8888, 8983,
    9000, 9001, 9042, 9060, 9080, 9090, 9091, 9092, 9100, 9200, 9300, 9418, 9443,
    9999, 10000, 10250, 11211, 15672, 27017, 27018, 50000, 50070,
})
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090}
TLS_PORTS = {443, 4443, 6443, 7443, 8443, 9443, 10250}
RISKY_PORTS = {21, 23, 135, 139, 445, 873, 1433, 1521, 2049, 2375, 2379, 3306, 3389,
               5432, 5601, 5900, 5984, 5985, 6379, 6443, 9200, 10250, 11211, 27017}


def service_name(port):
    if port in SERVICE_MAP:
        return SERVICE_MAP[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


class PortScanner:
    def __init__(self, ip, hostname, ports, timeout=1.0, concurrency=500,
                 use_nmap=False, quiet=False):
        self.ip = ip
        self.hostname = hostname
        self.ports = ports
        self.timeout = timeout
        self.concurrency = max(1, min(concurrency, 2000))
        self.use_nmap = use_nmap
        self.quiet = quiet

    # ── Step 1: asyncio connect scan (threads se kaafi tez) ──
    async def _check(self, port, sem, on_done):
        async with sem:
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(self.ip, port), self.timeout)
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
                return port
            except Exception:
                return None
            finally:
                on_done()

    async def _scan_all(self, on_done):
        sem = asyncio.Semaphore(self.concurrency)
        results = await asyncio.gather(*(self._check(p, sem, on_done) for p in self.ports))
        return sorted(p for p in results if p)

    def find_open(self):
        if self.quiet:
            return asyncio.run(self._scan_all(lambda: None))
        with Progress(SpinnerColumn(), TextColumn("[green]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      transient=True, console=console) as prog:
            task = prog.add_task("Scanning ports...", total=len(self.ports))
            return asyncio.run(self._scan_all(lambda: prog.advance(task)))

    # ── Step 2: open ports par service pehchano ──
    def _tls_wrap(self, sock):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(sock, server_hostname=self.hostname)

    def _http_probe(self, port, use_tls):
        sock = socket.create_connection((self.ip, port), timeout=3)
        try:
            if use_tls:
                sock = self._tls_wrap(sock)
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + self.hostname.encode()
                         + b"\r\nUser-Agent: " + USER_AGENT.encode() + b"\r\n\r\n")
            data = sock.recv(2048).decode(errors="ignore")
        finally:
            sock.close()
        if not data.startswith("HTTP/"):
            return None
        server = re.search(r"^server:\s*(.+)$", data, re.I | re.M)
        first = data.splitlines()[0]
        return (f"{first} | {server.group(1).strip()}" if server else first)[:90]

    def probe(self, port):
        """Returns (service, banner). Unknown ports par bhi HTTP/TLS try karta hai."""
        name = service_name(port)
        try:
            if port in TLS_PORTS:
                return name, self._http_probe(port, True) or "TLS service"
            if port in HTTP_PORTS:
                return name, self._http_probe(port, False) or ""
            # 1) wait — SSH/FTP/SMTP/MySQL khud pehle banner bhejte hain
            with socket.create_connection((self.ip, port), timeout=3) as s:
                s.settimeout(2)
                try:
                    data = s.recv(1024)
                except socket.timeout:
                    data = b""
            if data:
                text = data.decode(errors="ignore").strip()
                low = text.lower()
                if low.startswith("ssh-"):
                    name = "SSH"
                elif low.startswith("220") and "ftp" in low:
                    name = "FTP"
                elif low.startswith("220"):
                    name = "SMTP/FTP"
                elif "mysql" in low or "mariadb" in low:
                    name = "MySQL"
                return name, (text.splitlines()[0] if text else repr(data[:40]))[:90]
            # 2) chup hai? HTTP try karo, phir HTTPS
            for tls in (False, True):
                try:
                    b = self._http_probe(port, tls)
                    if b:
                        return ("HTTPS" if tls else "HTTP") + (f" ({name})" if name != "Unknown" else ""), b
                except Exception:
                    pass
            # 3) sirf TLS handshake?
            try:
                with socket.create_connection((self.ip, port), timeout=3) as s:
                    self._tls_wrap(s).close()
                return f"TLS ({name})" if name != "Unknown" else "TLS", ""
            except Exception:
                pass
        except Exception:
            pass
        return name, ""

    # ── Step 3 (optional): nmap -sV sirf open ports par ──
    def nmap_versions(self, ports):
        if not shutil.which("nmap"):
            console.print("[yellow]--nmap given but nmap is not installed (sudo apt install nmap)[/yellow]")
            return {}
        cmd = ["nmap", "-sV", "-Pn", "--version-light", "-p", ",".join(map(str, ports)),
               "-oX", "-", self.ip]
        try:
            with console.status("[green]Running nmap -sV on open ports..."):
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=600).stdout
            root = ET.fromstring(out)
        except Exception as e:
            console.print(f"[yellow]nmap failed: {e}[/yellow]")
            return {}
        info = {}
        for p in root.iter("port"):
            svc = p.find("service")
            if svc is not None:
                ver = " ".join(filter(None, [svc.get("product"), svc.get("version"),
                                             svc.get("extrainfo")]))
                info[int(p.get("portid"))] = (svc.get("name", ""), ver)
        return info

    def scan(self):
        open_ports = self.find_open()
        results = []
        with ThreadPoolExecutor(max_workers=30) as ex:
            for port, (svc, banner) in zip(open_ports, ex.map(self.probe, open_ports)):
                results.append({"port": port, "service": svc, "banner": banner})
        if self.use_nmap and results:
            nm = self.nmap_versions(open_ports)
            for r in results:
                if r["port"] in nm:
                    name, ver = nm[r["port"]]
                    r["service"] = name.upper() or r["service"]
                    if ver:
                        r["version"] = ver
        return results

    def run(self):
        section("Port Scanner", "green")
        console.print(f"[dim]Scanning {len(self.ports)} TCP ports on {self.ip} "
                      f"(concurrency {self.concurrency}, timeout {self.timeout}s)...[/dim]")
        start = time.time()
        results = self.scan()
        console.print(f"[dim]Done in {time.time() - start:.1f}s[/dim]")
        if not results:
            console.print("[yellow]No open ports found in the scanned range.[/yellow]")
            return results

        table = Table(title=f"Open Ports — {self.ip}", box=box.ROUNDED,
                      border_style="green", header_style="bold green")
        table.add_column("Port", style="bold yellow", justify="right", width=7)
        table.add_column("Service", style="cyan", width=16)
        table.add_column("Banner / Version", style="white")
        for r in results:
            port = f"[bold red]{r['port']} ⚠[/bold red]" if r["port"] in RISKY_PORTS else str(r["port"])
            table.add_row(port, r["service"], r.get("version") or r["banner"])
        console.print(table)
        if any(r["port"] in RISKY_PORTS for r in results):
            console.print("[red]⚠ = service that usually should not be exposed to the internet[/red]")
        return results


# ══════════════════════════════════════════════════════════════
#  4. SUBDOMAIN ENUMERATION
#     passive sources + brute force + permutations + live probe + takeover check
# ══════════════════════════════════════════════════════════════
DEFAULT_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "webmail", "smtp", "pop", "imap", "vpn", "api",
    "dev", "staging", "stage", "test", "blog", "shop", "store", "portal", "remote",
    "secure", "cdn", "app", "apps", "ns1", "ns2", "mx", "cloud", "m", "mobile",
    "beta", "old", "new", "static", "assets", "img", "images", "media", "login",
    "auth", "sso", "id", "accounts", "cpanel", "whm", "autodiscover", "autoconfig",
    "git", "gitlab", "jenkins", "ci", "jira", "confluence", "wiki", "status", "docs",
    "support", "help", "intranet", "internal", "uat", "qa", "demo", "dashboard",
    "panel", "grafana", "kibana", "monitor", "backup", "db", "sql", "files",
    "download", "upload", "s3", "storage", "crm", "erp", "hr", "careers", "jobs",
    "partner", "partners", "dev-api", "api-dev", "staging-api", "sandbox", "preprod",
    "prod", "v1", "v2", "web", "www2", "exchange", "owa", "office", "email", "news",
]
PERMUTATION_WORDS = ["dev", "test", "stage", "staging", "prod", "uat", "qa", "api",
                     "admin", "internal", "beta", "old", "new", "v1", "v2", "1", "2"]

# CNAME kis service par point kare to subdomain takeover possible hai
TAKEOVER_SIGNS = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "herokudns.com": "No such app",
    "s3.amazonaws.com": "NoSuchBucket",
    "s3-website": "NoSuchBucket",
    "azurewebsites.net": None,
    "cloudapp.net": None,
    "cloudapp.azure.com": None,
    "trafficmanager.net": None,
    "blob.core.windows.net": None,
    "myshopify.com": "Sorry, this shop is currently unavailable",
    "fastly.net": "Fastly error: unknown domain",
    "pantheonsite.io": "The gods are wise",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
    "zendesk.com": "Help Center Closed",
    "wordpress.com": "Do you want to register",
    "ghost.io": "Domain error",
}
HOST_RE = re.compile(r"^[a-z0-9*_.-]+$")


class SubdomainEnumerator:
    def __init__(self, domain, wordlist=None, threads=100, resolvers=None,
                 permute=False, probe=True):
        self.domain = domain
        self.wordlist = wordlist
        self.threads = threads
        self.permute = permute
        self.probe_http = probe
        self.resolver = dns.resolver.Resolver()
        if resolvers:
            self.resolver.nameservers = resolvers
        self.resolver.lifetime = 4
        self.resolver.timeout = 2
        self.http = requests.Session()
        self.http.headers["User-Agent"] = USER_AGENT

    # ── helpers ──
    def _clean(self, names):
        out = set()
        for n in names:
            n = str(n).strip().lower().rstrip(".")
            while n.startswith("*."):
                n = n[2:]
            if n.endswith("." + self.domain) and HOST_RE.match(n) and "*" not in n:
                out.add(n)
        return out

    def _get(self, url, timeout=25):
        r = self.http.get(url, timeout=timeout)
        r.raise_for_status()
        return r

    # ── passive sources (har ek alag function, sab parallel chalte hain) ──
    def src_crtsh(self):
        data = self._get(f"https://crt.sh/?q=%25.{self.domain}&output=json", 40).json()
        return {n for e in data for n in e.get("name_value", "").splitlines()}

    def src_certspotter(self):
        data = self._get("https://api.certspotter.com/v1/issuances?domain="
                         f"{self.domain}&include_subdomains=true&expand=dns_names").json()
        return {n for e in data for n in e.get("dns_names", [])}

    def src_hackertarget(self):
        text = self._get(f"https://api.hackertarget.com/hostsearch/?q={self.domain}").text
        if "," not in text:            # "API count exceeded" etc.
            raise ValueError(text.strip()[:60])
        return {line.split(",")[0] for line in text.splitlines()}

    def src_anubis(self):
        return set(self._get(f"https://jldc.me/anubis/subdomains/{self.domain}").json())

    def src_otx(self):
        data = self._get("https://otx.alienvault.com/api/v1/indicators/domain/"
                         f"{self.domain}/passive_dns").json()
        return {e.get("hostname", "") for e in data.get("passive_dns", [])}

    def src_wayback(self):
        text = self._get("https://web.archive.org/cdx/search/cdx?url=*."
                         f"{self.domain}/*&output=txt&fl=original&collapse=urlkey&limit=20000", 45).text
        hosts = set()
        for line in text.splitlines():
            m = re.match(r"^[a-z]+://([^/:?#]+)", line.strip(), re.I)
            if m:
                hosts.add(m.group(1))
        return hosts

    def src_tls_sans(self):
        ctx = ssl.create_default_context()
        with socket.create_connection((self.domain, 443), timeout=6) as s:
            with ctx.wrap_socket(s, server_hostname=self.domain) as ss:
                cert = ss.getpeercert()
        return {v for k, v in cert.get("subjectAltName", ()) if k == "DNS"}

    def passive(self):
        sources = {
            "crt.sh": self.src_crtsh, "CertSpotter": self.src_certspotter,
            "HackerTarget": self.src_hackertarget, "Anubis": self.src_anubis,
            "AlienVault OTX": self.src_otx, "Wayback Machine": self.src_wayback,
            "TLS cert SANs": self.src_tls_sans,
        }
        found, stats = {}, {}
        with console.status("[blue]Querying passive sources in parallel..."):
            with ThreadPoolExecutor(max_workers=len(sources)) as ex:
                futs = {ex.submit(fn): name for name, fn in sources.items()}
                for fut in as_completed(futs):
                    name = futs[fut]
                    try:
                        names = self._clean(fut.result())
                        stats[name] = len(names)
                        for n in names:
                            found.setdefault(n, name)
                    except Exception as e:
                        stats[name] = f"failed ({type(e).__name__})"
        return found, stats

    # ── wordlist / permutations ──
    def load_words(self):
        if not self.wordlist:
            return DEFAULT_SUBDOMAINS
        try:
            with open(self.wordlist, encoding="utf-8", errors="ignore") as f:
                return [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
        except OSError as e:
            console.print(f"[red]Could not read wordlist ({e}), using built-in list.[/red]")
            return DEFAULT_SUBDOMAINS

    def permutations(self, live_hosts):
        """api.example.com mila -> api-dev, dev-api, api2, dev.api ... try karo"""
        labels = {h[: -len(self.domain) - 1].split(".")[0] for h in live_hosts}
        out = set()
        for lbl in labels:
            for w in PERMUTATION_WORDS:
                if w == lbl:
                    continue
                for cand in (f"{lbl}-{w}", f"{w}-{lbl}", f"{lbl}{w}", f"{w}.{lbl}"):
                    out.add(f"{cand}.{self.domain}")
        return out

    # ── DNS resolution ──
    def resolve_host(self, host):
        """Returns (ips, cname) — ips empty ho to host resolve nahi hua."""
        try:
            ans = self.resolver.resolve(host, "A")
            ips = sorted({r.address for r in ans})
            cname = str(ans.canonical_name).rstrip(".").lower()
            return ips, (cname if cname != host else "")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            try:  # dangling CNAME? (takeover ke liye important)
                ans = self.resolver.resolve(host, "CNAME")
                return [], str(ans[0].target).rstrip(".").lower()
            except Exception:
                return [], ""
        except Exception:
            return [], ""

    def wildcard_ips(self):
        ips = set()
        for _ in range(2):
            got, _ = self.resolve_host(f"{uuid.uuid4().hex[:16]}.{self.domain}")
            ips.update(got)
        return ips

    def resolve_many(self, hosts, label, wild):
        found = {}
        with Progress(SpinnerColumn(), TextColumn("[blue]{task.description}"), BarColumn(),
                      TextColumn("{task.completed}/{task.total}"),
                      transient=True, console=console) as prog:
            task = prog.add_task(label, total=len(hosts))
            with ThreadPoolExecutor(max_workers=self.threads) as ex:
                futs = {ex.submit(self.resolve_host, h): h for h in hosts}
                for fut in as_completed(futs):
                    ips, cname = fut.result()
                    host = futs[fut]
                    if ips and not (wild and set(ips) <= wild):
                        found[host] = {"ips": ips, "cname": cname}
                    elif not ips and cname:
                        found[host] = {"ips": [], "cname": cname}   # dangling
                    prog.advance(task)
        return found

    # ── live HTTP probe + takeover check ──
    def http_probe(self, host):
        for scheme in ("https", "http"):
            try:
                r = self.http.get(f"{scheme}://{host}", timeout=6, verify=False, allow_redirects=True)
                title = re.search(r"<title[^>]*>(.*?)</title>", r.text[:50000], re.I | re.S)
                return {"url": r.url, "status": r.status_code,
                        "title": html.unescape(title.group(1).strip())[:60] if title else "",
                        "body": r.text[:20000]}
            except requests.RequestException:
                continue
        return None

    def takeover_check(self, info, web):
        cname = info.get("cname", "")
        for svc, sign in TAKEOVER_SIGNS.items():
            if svc in cname:
                if not info["ips"]:
                    return f"CNAME → {cname} does not resolve (dangling)"
                if sign and web and sign.lower() in web.get("body", "").lower():
                    return f"CNAME → {cname} shows '{sign}'"
        return ""

    # ── main ──
    def run(self):
        section("Subdomain Enumeration", "blue")
        passive, stats = self.passive()
        st = Table(title="Passive Sources", box=box.SIMPLE, header_style="bold blue")
        st.add_column("Source", style="cyan")
        st.add_column("Names", justify="right")
        for name, val in sorted(stats.items()):
            st.add_row(name, f"[green]{val}[/green]" if isinstance(val, int) else f"[yellow]{val}[/yellow]")
        console.print(st)

        sources = dict(passive)
        for w in self.load_words():
            sources.setdefault(f"{w}.{self.domain}", "wordlist")
        sources.pop(self.domain, None)

        wild = self.wildcard_ips()
        if wild:
            console.print(f"[yellow]⚠ Wildcard DNS detected (*.{self.domain} → "
                          f"{', '.join(sorted(wild))}). Matching results are filtered out.[/yellow]")

        found = self.resolve_many(list(sources), f"Resolving {len(sources)} names...", wild)

        if self.permute:
            live = [h for h, i in found.items() if i["ips"]]
            perms = self.permutations(live) - set(sources)
            if perms:
                extra = self.resolve_many(list(perms), f"Trying {len(perms)} permutations...", wild)
                for h in extra:
                    sources[h] = "permutation"
                found.update(extra)
                console.print(f"[green]✓ Permutations found {len(extra)} extra hosts[/green]")

        if self.probe_http and found:
            with ThreadPoolExecutor(max_workers=30) as ex:
                webs = dict(zip(found, ex.map(self.http_probe, found)))
        else:
            webs = {}

        results = []
        for host in sorted(found):
            info, web = found[host], webs.get(host)
            results.append({
                "host": host, "ip": ", ".join(info["ips"]), "cname": info["cname"],
                "source": sources.get(host, ""),
                "status": web["status"] if web else "", "title": web["title"] if web else "",
                "takeover": self.takeover_check(info, web),
            })

        if not results:
            console.print("[yellow]No subdomains resolved.[/yellow]")
            return results

        table = Table(title=f"Subdomains — {self.domain}", box=box.ROUNDED,
                      border_style="blue", header_style="bold blue")
        table.add_column("Subdomain", style="cyan")
        table.add_column("IP / CNAME", style="yellow")
        if self.probe_http:
            table.add_column("HTTP", justify="right")
            table.add_column("Title", style="dim", max_width=30)
        table.add_column("Source", style="dim")
        for s in results:
            target = s["ip"] or f"[dim]→ {s['cname']}[/dim]"
            if s["cname"] and s["ip"]:
                target += f"\n[dim]→ {s['cname']}[/dim]"
            host = f"[bold red]{s['host']} ⚠[/bold red]" if s["takeover"] else s["host"]
            row = [host, target]
            if self.probe_http:
                code = s["status"]
                color = "green" if str(code).startswith("2") else "yellow" if code else "dim"
                row += [f"[{color}]{code or '—'}[/{color}]", s["title"]]
            table.add_row(*row, s["source"])
        console.print(table)

        live = sum(1 for s in results if s["status"])
        console.print(f"[green]✓ {len(results)} subdomains resolved"
                      + (f", {live} with a live web server" if self.probe_http else "")
                      + f" (checked {len(sources)} names)[/green]")
        for s in results:
            if s["takeover"]:
                console.print(f"[bold red]⚠ Possible subdomain takeover: {s['host']} — "
                              f"{s['takeover']} (verify manually)[/bold red]")
        return results


def scan_subdomain_hosts(subdomains, main_ip, ports, timeout, concurrency, max_hosts):
    """Subdomains ke unique IPs par bhi port scan (top ports)."""
    ip_hosts = {}
    for s in subdomains:
        for ip in filter(None, s["ip"].split(", ")):
            if ip != main_ip:
                ip_hosts.setdefault(ip, []).append(s["host"])
    if not ip_hosts:
        return {}
    section(f"Port Scan — Subdomain Hosts ({min(len(ip_hosts), max_hosts)} IPs)", "green")
    if len(ip_hosts) > max_hosts:
        console.print(f"[dim]{len(ip_hosts)} unique IPs, scanning first {max_hosts} "
                      "(change with --max-hosts)[/dim]")
    out = {}
    table = Table(box=box.ROUNDED, border_style="green", header_style="bold green")
    table.add_column("IP", style="yellow")
    table.add_column("Hosts", style="cyan", max_width=40)
    table.add_column("Open Ports", style="white")
    with Progress(SpinnerColumn(), TextColumn("[green]{task.description}"), BarColumn(),
                  TextColumn("{task.completed}/{task.total}"), transient=True, console=console) as prog:
        task = prog.add_task("Scanning hosts...", total=min(len(ip_hosts), max_hosts))
        for ip, hosts in list(ip_hosts.items())[:max_hosts]:
            res = PortScanner(ip, hosts[0], ports, timeout, concurrency, quiet=True).scan()
            out[ip] = {"hosts": hosts, "ports": res}
            ports_txt = ", ".join(
                f"[bold red]{p['port']}[/bold red]" if p["port"] in RISKY_PORTS else str(p["port"])
                for p in res) or "[dim]none[/dim]"
            table.add_row(ip, "\n".join(hosts[:4]) + (" …" if len(hosts) > 4 else ""), ports_txt)
            prog.advance(task)
    console.print(table)
    return out

# ══════════════════════════════════════════════════════════════
#  5. HTTP HEADERS + WEB FINGERPRINT
# ══════════════════════════════════════════════════════════════
class HTTPAnalyzer:
    SECURITY_HEADERS = {
        "Strict-Transport-Security": "HSTS",
        "Content-Security-Policy": "CSP",
        "X-Frame-Options": "Clickjacking Protection",
        "X-Content-Type-Options": "MIME Sniffing Protection",
        "Referrer-Policy": "Referrer Policy",
        "Permissions-Policy": "Permissions Policy",
    }
    LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                     "X-Generator", "X-Drupal-Cache", "X-Varnish", "Via"]
    TECH_HINTS = {
        "WordPress": ["wp-content", "wp-includes"], "Drupal": ["drupal.js", "Drupal.settings"],
        "Joomla": ["/media/jui/", "Joomla!"], "Shopify": ["cdn.shopify.com"],
        "React": ["data-reactroot", "__NEXT_DATA__"], "Next.js": ["__NEXT_DATA__", "/_next/"],
        "Vue.js": ["data-v-", "__NUXT__"], "Angular": ["ng-version"],
        "jQuery": ["jquery"], "Bootstrap": ["bootstrap"], "Cloudflare": ["cdn-cgi"],
        "Google Analytics": ["googletagmanager.com", "google-analytics.com"],
    }

    def __init__(self, target):
        self.target = target
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def get(self, url):
        return self.session.get(url, timeout=10, verify=False, allow_redirects=True)

    def run(self):
        section("HTTP Headers & Web Fingerprint", "red")
        resp = None
        for scheme in ("https", "http"):
            try:
                resp = self.get(f"{scheme}://{self.target}")
                break
            except requests.RequestException as e:
                console.print(f"[dim]{scheme}:// failed — {type(e).__name__}[/dim]")
        if resp is None:
            console.print("[red]No HTTP(S) service reachable.[/red]")
            return {}

        base = resp.url.split("/", 3)[:3]
        base = "/".join(base)
        results = {"final_url": resp.url, "status": resp.status_code,
                   "redirects": [r.url for r in resp.history],
                   "headers": dict(resp.headers)}

        # Security headers
        stable = Table(title=f"Security Headers — {resp.url}", box=box.ROUNDED,
                       border_style="red", header_style="bold red")
        stable.add_column("Header", style="cyan", width=28)
        stable.add_column("Status", width=11)
        stable.add_column("Value", style="dim")
        missing = []
        for header, desc in self.SECURITY_HEADERS.items():
            val = resp.headers.get(header)
            if val:
                stable.add_row(f"{desc}\n[dim]{header}[/dim]", "[green]✓ Present[/green]", val[:70])
            else:
                missing.append(header)
                stable.add_row(f"{desc}\n[dim]{header}[/dim]", "[red]✗ Missing[/red]", "")
        console.print(stable)
        results["missing_security_headers"] = missing

        # Cookies
        cookies = []
        for c in resp.cookies:
            flags = []
            if not c.secure:
                flags.append("no Secure")
            if not c.has_nonstandard_attr("HttpOnly") and not c.has_nonstandard_attr("httponly"):
                flags.append("no HttpOnly")
            cookies.append({"name": c.name, "issues": flags})
        results["cookies"] = cookies

        # Tech fingerprint
        body = resp.text[:300000]
        title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        tech = sorted({name for name, hints in self.TECH_HINTS.items()
                       if any(h.lower() in body.lower() for h in hints)})
        leaks = {h: resp.headers[h] for h in self.LEAKY_HEADERS if h in resp.headers}
        results.update({"title": html.unescape(title.group(1).strip())[:120] if title else "",
                        "technologies": tech, "leaky_headers": leaks})

        # robots.txt / security.txt
        extras = {}
        for path in ("/robots.txt", "/.well-known/security.txt"):
            try:
                r = self.get(base + path)
                if r.status_code == 200 and "<html" not in r.text[:500].lower():
                    extras[path] = r.text[:3000]
            except requests.RequestException:
                pass
        results["files"] = extras
        disallowed = re.findall(r"(?im)^disallow:\s*(\S+)", extras.get("/robots.txt", ""))

        lines = [
            f"[bold]Final URL:[/bold] [cyan]{resp.url}[/cyan]",
            f"[bold]Status:[/bold] {resp.status_code}"
            + (f"  [dim]({len(resp.history)} redirect(s))[/dim]" if resp.history else ""),
            f"[bold]Title:[/bold] {results['title'] or '—'}",
            f"[bold]Technologies:[/bold] {', '.join(tech) or '—'}",
        ]
        for h, v in leaks.items():
            lines.append(f"[bold]{h}:[/bold] [yellow]{v}[/yellow]")
        for c in cookies:
            if c["issues"]:
                lines.append(f"[bold]Cookie[/bold] {c['name']}: [red]{', '.join(c['issues'])}[/red]")
        lines.append(f"[bold]robots.txt:[/bold] {'found' if '/robots.txt' in extras else 'not found'}"
                     + (f" — {len(disallowed)} disallowed paths: {', '.join(disallowed[:8])}"
                        if disallowed else ""))
        lines.append(f"[bold]security.txt:[/bold] "
                     f"{'found' if '/.well-known/security.txt' in extras else 'not found'}")
        console.print(Panel("\n".join(lines), title="[bold]Web Fingerprint[/bold]", border_style="red"))
        return results


# ══════════════════════════════════════════════════════════════
#  6. SSL / TLS CERTIFICATE
# ══════════════════════════════════════════════════════════════
class SSLInspector:
    def __init__(self, hostname, port=443):
        self.hostname = hostname
        self.port = port

    def run(self):
        section("SSL / TLS Certificate", "bright_magenta")
        results = {}
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((self.hostname, self.port), timeout=6) as s:
                with ctx.wrap_socket(s, server_hostname=self.hostname) as ss:
                    cert = ss.getpeercert()
                    results["tls_version"] = ss.version()
                    results["cipher"] = ss.cipher()[0]
            results["valid"] = True
        except ssl.SSLCertVerificationError as e:
            console.print(f"[bold red]✗ Invalid certificate: {e.verify_message}[/bold red]")
            return {"valid": False, "error": e.verify_message}
        except Exception as e:
            console.print(f"[yellow]No TLS on {self.hostname}:{self.port} ({type(e).__name__})[/yellow]")
            return {}

        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        expires = datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]),
                                                  datetime.timezone.utc)
        days_left = (expires - datetime.datetime.now(datetime.timezone.utc)).days
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        results.update({
            "subject": subject.get("commonName"), "issuer": issuer.get("organizationName"),
            "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
            "days_left": days_left, "sans": sans,
        })

        color = "red" if days_left < 15 else "yellow" if days_left < 30 else "green"
        table = Table(title=f"Certificate — {self.hostname}", box=box.ROUNDED,
                      border_style="bright_magenta", header_style="bold bright_magenta")
        table.add_column("Field", style="bold yellow", width=14)
        table.add_column("Value", style="white")
        table.add_row("Common Name", str(results["subject"]))
        table.add_row("Issuer", str(results["issuer"]))
        table.add_row("Valid From", results["not_before"])
        table.add_row("Expires", f"{results['not_after']}  [{color}]({days_left} days left)[/{color}]")
        table.add_row("TLS / Cipher", f"{results['tls_version']} / {results['cipher']}")
        table.add_row(f"SANs ({len(sans)})", "\n".join(sans[:15]) + ("\n…" if len(sans) > 15 else ""))
        console.print(table)
        return results


# ══════════════════════════════════════════════════════════════
#  7. EMAIL SECURITY (SPF / DMARC / DKIM)
# ══════════════════════════════════════════════════════════════
class EmailSecurity:
    DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"]

    def __init__(self, domain):
        self.domain = domain

    @staticmethod
    def txt(name):
        try:
            return [b"".join(r.strings).decode(errors="ignore")
                    for r in dns.resolver.resolve(name, "TXT", lifetime=5)]
        except Exception:
            return []

    def run(self):
        section("Email Security (SPF / DMARC / DKIM)", "bright_blue")
        spf = [t for t in self.txt(self.domain) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in self.txt(f"_dmarc.{self.domain}") if t.lower().startswith("v=dmarc1")]
        dkim = [s for s in self.DKIM_SELECTORS
                if any("p=" in t for t in self.txt(f"{s}._domainkey.{self.domain}"))]

        findings = []
        if not spf:
            findings.append("No SPF record — domain can be spoofed more easily")
        elif len(spf) > 1:
            findings.append("Multiple SPF records — this makes SPF invalid")
        elif spf[0].rstrip().endswith("+all"):
            findings.append("SPF ends with +all — allows ANY server to send mail")
        elif spf[0].rstrip().endswith("?all"):
            findings.append("SPF ends with ?all (neutral) — weak protection")
        if not dmarc:
            findings.append("No DMARC record")
        else:
            policy = re.search(r"p=(\w+)", dmarc[0])
            if policy and policy.group(1).lower() == "none":
                findings.append("DMARC policy is p=none (monitor only, not enforced)")

        table = Table(title=f"Email Security — {self.domain}", box=box.ROUNDED,
                      border_style="bright_blue", header_style="bold bright_blue")
        table.add_column("Check", style="bold yellow", width=8)
        table.add_column("Status", width=11)
        table.add_column("Record", style="dim")
        table.add_row("SPF", "[green]✓ Found[/green]" if spf else "[red]✗ Missing[/red]", "\n".join(spf))
        table.add_row("DMARC", "[green]✓ Found[/green]" if dmarc else "[red]✗ Missing[/red]", "\n".join(dmarc))
        table.add_row("DKIM", "[green]✓ Found[/green]" if dkim else "[yellow]? Unknown[/yellow]",
                      ("selectors: " + ", ".join(dkim)) if dkim else "no common selector matched")
        console.print(table)
        for f in findings:
            console.print(f"[red]• {f}[/red]")
        if not findings:
            console.print("[green]✓ SPF and DMARC look properly configured[/green]")
        return {"spf": spf, "dmarc": dmarc, "dkim_selectors": dkim, "findings": findings}


# ══════════════════════════════════════════════════════════════
#  8. GEO-IP / ASN
# ══════════════════════════════════════════════════════════════
class GeoIPLookup:
    def __init__(self, ip):
        self.ip = ip

    def run(self):
        section("GeoIP & ASN Information", "yellow")
        data = {}
        try:   # ipwho.is — free, no API key
            d = requests.get(f"https://ipwho.is/{self.ip}", timeout=8,
                             headers={"User-Agent": USER_AGENT}).json()
            if d.get("success"):
                conn = d.get("connection", {})
                data = {"ip": d.get("ip"), "city": d.get("city"), "region": d.get("region"),
                        "country": d.get("country"), "latitude": d.get("latitude"),
                        "longitude": d.get("longitude"), "org": conn.get("org") or conn.get("isp"),
                        "asn": f"AS{conn.get('asn')}" if conn.get("asn") else None,
                        "timezone": (d.get("timezone") or {}).get("id")}
            else:
                console.print(f"[yellow]ipwho.is: {d.get('message', 'lookup failed')}[/yellow]")
        except Exception as e:
            console.print(f"[yellow]ipwho.is failed ({type(e).__name__}), trying ipapi.co...[/yellow]")

        if not data:
            try:
                d = requests.get(f"https://ipapi.co/{self.ip}/json/", timeout=8,
                                 headers={"User-Agent": USER_AGENT}).json()
                if d.get("error"):
                    console.print(f"[red]ipapi.co: {d.get('reason')}[/red]")
                    return {}
                data = {"ip": d.get("ip"), "city": d.get("city"), "region": d.get("region"),
                        "country": d.get("country_name"), "latitude": d.get("latitude"),
                        "longitude": d.get("longitude"), "org": d.get("org"),
                        "asn": d.get("asn"), "timezone": d.get("timezone")}
            except Exception as e:
                console.print(f"[red]GeoIP lookup failed: {e}[/red]")
                return {}

        table = Table(title=f"GeoIP — {self.ip}", box=box.ROUNDED,
                      border_style="yellow", header_style="bold yellow")
        table.add_column("Field", style="bold cyan", width=12)
        table.add_column("Value", style="white")
        for k, v in data.items():
            if v not in (None, ""):
                table.add_row(k.replace("_", " ").title(), str(v))
        console.print(table)
        return data


# ══════════════════════════════════════════════════════════════
#  SUMMARY + REPORTS
# ══════════════════════════════════════════════════════════════
def collect_findings(r):
    """Saare modules se important issues ek list mein."""
    out = []
    for ns in (r.get("dns") or {}).get("zone_transfer", {}) or {}:
        out.append(("HIGH", f"DNS zone transfer allowed on {ns}"))
    for p in r.get("ports") or []:
        if p["port"] in RISKY_PORTS:
            out.append(("MEDIUM", f"Port {p['port']} ({p['service']}) exposed"))
    s = r.get("ssl") or {}
    if s.get("valid") is False:
        out.append(("HIGH", f"Invalid TLS certificate: {s.get('error')}"))
    elif s.get("days_left") is not None and s["days_left"] < 30:
        out.append(("MEDIUM", f"TLS certificate expires in {s['days_left']} days"))
    h = r.get("http") or {}
    if h.get("final_url", "").startswith("http://"):
        out.append(("MEDIUM", "Site served over plain HTTP (no HTTPS redirect)"))
    for m in h.get("missing_security_headers", []):
        out.append(("LOW", f"Missing security header: {m}"))
    for k, v in (h.get("leaky_headers") or {}).items():
        if any(ch.isdigit() for ch in v):
            out.append(("LOW", f"Version disclosure in {k}: {v}"))
    for f in (r.get("email") or {}).get("findings", []):
        out.append(("MEDIUM", f"Email: {f}"))
    for sd in r.get("subdomains") or []:
        if sd.get("takeover"):
            out.append(("HIGH", f"Possible subdomain takeover: {sd['host']} ({sd['takeover']})"))
    for ip, info in (r.get("sub_ports") or {}).items():
        for p in info["ports"]:
            if p["port"] in RISKY_PORTS:
                out.append(("MEDIUM", f"Port {p['port']} ({p['service']}) exposed on "
                                      f"{info['hosts'][0]} ({ip})"))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(out, key=lambda f: order[f[0]])


def print_summary(r):
    section("RECONNAISSANCE SUMMARY", "white")
    tree = Tree(f"[bold cyan]🎯 {r['target']}[/bold cyan]  [dim]({r['ip']})[/dim]")

    if any(v for k, v in (r.get("dns") or {}).items() if k != "zone_transfer"):
        node = tree.add("[bold cyan]📡 DNS[/bold cyan]")
        for rtype, vals in r["dns"].items():
            if rtype != "zone_transfer" and vals:
                node.add(f"[yellow]{rtype}[/yellow]: {', '.join(vals[:3])}"
                         + (" …" if len(vals) > 3 else ""))
    if r.get("ports") is not None and "ports" in r["modules"]:
        node = tree.add(f"[bold green]🔓 Open Ports ({len(r['ports'])})[/bold green]")
        for p in r["ports"][:15]:
            node.add(f"[green]{p['port']}[/green] — {p['service']}")
        if len(r["ports"]) > 15:
            node.add(f"[dim]…and {len(r['ports']) - 15} more[/dim]")
    if r.get("subdomains"):
        node = tree.add(f"[bold blue]🌐 Subdomains ({len(r['subdomains'])})[/bold blue]")
        for s in r["subdomains"][:10]:
            node.add(f"[blue]{s['host']}[/blue] → {s['ip'] or s.get('cname', '')}")
        if len(r["subdomains"]) > 10:
            node.add(f"[dim]…and {len(r['subdomains']) - 10} more[/dim]")
    if r.get("sub_ports"):
        n = sum(len(v["ports"]) for v in r["sub_ports"].values())
        tree.add(f"[bold green]🖧 Subdomain hosts scanned[/bold green]: {len(r['sub_ports'])} IPs, "
                 f"{n} open ports")
    if r.get("http"):
        tech = ", ".join(r["http"].get("technologies", [])) or "—"
        tree.add(f"[bold red]🕸 Web[/bold red]: {r['http'].get('status')} · {tech}")
    if r.get("geo"):
        g = r["geo"]
        tree.add(f"[bold yellow]📍 Location[/bold yellow]: {g.get('city') or '?'}, "
                 f"{g.get('country') or '?'} · {g.get('org') or 'N/A'}")
    console.print(tree)

    findings = r["findings"]
    if findings:
        t = Table(title="Findings", box=box.ROUNDED, border_style="red", header_style="bold red")
        t.add_column("Severity", width=8)
        t.add_column("Issue")
        colors = {"HIGH": "bold red", "MEDIUM": "yellow", "LOW": "dim"}
        for sev, msg in findings:
            t.add_row(f"[{colors[sev]}]{sev}[/{colors[sev]}]", msg)
        console.print(t)
    else:
        console.print("[green]✓ No notable findings[/green]")


def write_html(r, path):
    esc = lambda v: html.escape(str(v))

    def kv_table(d):
        rows = "".join(f"<tr><th>{esc(k)}</th><td>{esc(', '.join(map(str, v)) if isinstance(v, list) else v)}</td></tr>"
                       for k, v in d.items() if v not in (None, "", [], {}))
        return f"<table>{rows}</table>" if rows else "<p class=muted>No data</p>"

    def list_table(rows, cols):
        if not rows:
            return "<p class=muted>None found</p>"
        head = "".join(f"<th>{esc(c)}</th>" for c in cols)
        body = "".join("<tr>" + "".join(f"<td>{esc(row.get(c, ''))}</td>" for c in cols) + "</tr>"
                       for row in rows)
        return f"<table><tr>{head}</tr>{body}</table>"

    parts = []
    if r["findings"]:
        parts.append("<h2>Findings</h2>" + "".join(
            f"<div class='f {s.lower()}'><b>{s}</b> {esc(m)}</div>" for s, m in r["findings"]))
    if r.get("dns"):
        parts.append("<h2>DNS</h2>" + kv_table({k: v for k, v in r["dns"].items() if k != "zone_transfer"}))
    if r.get("whois"):
        parts.append("<h2>WHOIS</h2>" + kv_table(r["whois"]))
    if "ports" in r["modules"]:
        parts.append("<h2>Open Ports</h2>" + list_table(r.get("ports") or [], ["port", "service", "banner", "version"]))
    if "subs" in r["modules"]:
        parts.append("<h2>Subdomains</h2>" + list_table(r.get("subdomains") or [],
                                 ["host", "ip", "cname", "status", "title", "source", "takeover"]))
    if r.get("sub_ports"):
        rows = [{"ip": ip, "hosts": ", ".join(v["hosts"]),
                 "open ports": ", ".join(str(p["port"]) for p in v["ports"]) or "none"}
                for ip, v in r["sub_ports"].items()]
        parts.append("<h2>Subdomain Hosts — Port Scan</h2>" + list_table(rows, ["ip", "hosts", "open ports"]))
    if r.get("http"):
        h = r["http"]
        parts.append("<h2>Web</h2>" + kv_table({
            "Final URL": h.get("final_url"), "Status": h.get("status"), "Title": h.get("title"),
            "Technologies": h.get("technologies"),
            "Missing security headers": h.get("missing_security_headers"), **h.get("leaky_headers", {})}))
    if r.get("ssl"):
        parts.append("<h2>SSL / TLS</h2>" + kv_table(r["ssl"]))
    if r.get("email"):
        parts.append("<h2>Email Security</h2>" + kv_table(
            {k: v for k, v in r["email"].items() if k != "findings"}))
    if r.get("geo"):
        parts.append("<h2>GeoIP</h2>" + kv_table(r["geo"]))

    doc = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>R3con Clown — {esc(r['target'])}</title><style>
body{{font:14px/1.5 system-ui,sans-serif;background:#0d1117;color:#e6edf3;max-width:1000px;margin:auto;padding:24px}}
h1{{color:#58a6ff;margin-bottom:0}}h2{{color:#79c0ff;border-bottom:1px solid #30363d;padding-bottom:4px;margin-top:32px}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:6px 10px;border-bottom:1px solid #21262d;vertical-align:top;word-break:break-word}}
th{{color:#d2a8ff;width:220px}}.muted{{color:#8b949e}}.f{{padding:6px 10px;margin:4px 0;border-left:4px solid;background:#161b22}}
.high{{border-color:#f85149}}.medium{{border-color:#d29922}}.low{{border-color:#8b949e}}</style></head><body>
<h1>🤡 R3con Clown Report</h1>
<p class=muted>Target: <b>{esc(r['target'])}</b> ({esc(r['ip'])}) · {esc(r['timestamp'])} · v{VERSION}</p>
{''.join(parts)}
<p class=muted style="margin-top:40px">For authorized security testing only.</p></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


def save_reports(r, output):
    if output:
        base = re.sub(r"\.(json|html?)$", "", output, flags=re.I)
    else:
        safe = re.sub(r"[^\w.-]", "_", r["target"])
        base = f"recon_{safe}_{datetime.datetime.now():%Y%m%d_%H%M%S}"

    json_data = dict(r)
    json_data["findings"] = [{"severity": s, "issue": m} for s, m in r["findings"]]
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(json_data, f, indent=2, default=str)
    write_html(r, base + ".html")
    console.print(Panel(f"[bold green]✓ Reports saved:[/bold green]\n"
                        f"  [cyan]{base}.json[/cyan]\n  [cyan]{base}.html[/cyan]",
                        border_style="green", expand=False))


# ══════════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════════
def parse_args():
    p = argparse.ArgumentParser(
        prog="recon.py",
        description="R3con Clown — all-in-one reconnaissance tool (authorized use only)",
        epilog="Examples:\n"
               "  python recon.py -t example.com\n"
               "  python recon.py -t example.com -m dns,subs,ssl,email\n"
               "  python recon.py -t 10.0.0.5 -m ports -p all --threads 1000\n"
               "  python recon.py -t example.com -m subs --permute --scan-subs\n"
               "  python recon.py -t example.com -m ports -p top --nmap\n"
               "  python recon.py -t example.com -w words.txt -o reports/example",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-t", "--target", help="domain, URL or IP address")
    p.add_argument("-m", "--modules", default="all",
                   help=f"comma separated: {','.join(ALL_MODULES)} or all (default: all)")
    g = p.add_argument_group("port scan")
    g.add_argument("-p", "--ports", default="default",
                   help="1-1024 | 22,80,443 | top (~130 common) | all (1-65535). "
                        "Default: 1-1024 + top ports")
    g.add_argument("--threads", type=int, default=500,
                   help="parallel connections for port scan (default: 500, max 2000)")
    g.add_argument("--timeout", type=float, default=1.0, help="port connect timeout in seconds")
    g.add_argument("--nmap", action="store_true",
                   help="run 'nmap -sV' on open ports for exact versions (needs nmap)")
    s = p.add_argument_group("subdomains")
    s.add_argument("-w", "--wordlist", help="subdomain wordlist file (e.g. SecLists)")
    s.add_argument("--resolvers", help="DNS servers, e.g. 1.1.1.1,8.8.8.8 (default: system)")
    s.add_argument("--permute", action="store_true",
                   help="try permutations of found names (api -> api-dev, dev-api, api2 ...)")
    s.add_argument("--no-probe", action="store_true", help="don't check which subdomains serve HTTP")
    s.add_argument("--scan-subs", action="store_true",
                   help="also port scan subdomain IPs (top ports)")
    s.add_argument("--max-hosts", type=int, default=20,
                   help="max subdomain IPs to port scan (default: 20)")
    p.add_argument("-o", "--output", help="report base name (writes .json and .html)")
    p.add_argument("--no-report", action="store_true", help="do not save report files")
    p.add_argument("--no-banner", action="store_true", help="hide ASCII banner")
    return p.parse_args()


def interactive_modules():
    console.print("\n[bold]Select modules:[/bold]")
    for i, m in enumerate(ALL_MODULES, 1):
        console.print(f"  [cyan][{i}][/cyan] {m}")
    console.print("  [cyan][A][/cyan] all (recommended)")
    choice = console.input("[bold]Choice [A / 1-8, comma separated]: [/bold]").strip().lower()
    if not choice or choice == "a":
        return "all"
    names = []
    for c in choice.replace(" ", "").split(","):
        if c.isdigit() and 1 <= int(c) <= len(ALL_MODULES):
            names.append(ALL_MODULES[int(c) - 1])
        elif c in ALL_MODULES:
            names.append(c)
        else:
            console.print(f"[yellow]Ignoring invalid choice: {c}[/yellow]")
    return ",".join(names) or "all"


def main():
    args = parse_args()
    if not args.no_banner:
        print_banner()

    interactive = not args.target
    raw = args.target or console.input("\n[bold]Target domain / URL / IP:[/bold] ")
    target, web_port = clean_target(raw)
    if not target:
        console.print("[red]No target provided. Exiting.[/red]")
        sys.exit(1)

    ip = target if is_ip(target) else resolve(target)
    if not ip:
        console.print(f"[red]✗ Could not resolve {target}[/red]")
        sys.exit(1)
    console.print(f"\n[green]✓ Target:[/green] {target} → [bold cyan]{ip}[/bold cyan]")

    spec = interactive_modules() if interactive else args.modules
    if spec.strip().lower() == "all":
        modules = list(ALL_MODULES)
    else:
        modules = []
        for m in spec.lower().replace(" ", "").split(","):
            if m in ALL_MODULES:
                modules.append(m)
            elif m:
                console.print(f"[yellow]Unknown module '{m}' ignored. "
                              f"Valid: {', '.join(ALL_MODULES)}[/yellow]")
    if is_ip(target):
        skipped = [m for m in modules if m in DOMAIN_ONLY]
        modules = [m for m in modules if m not in DOMAIN_ONLY]
        if skipped:
            console.print(f"[dim]Target is an IP — skipping domain-only modules: {', '.join(skipped)}[/dim]")
    if not modules:
        console.print("[red]No valid modules selected.[/red]")
        sys.exit(1)

    try:
        ports = parse_ports("1-1024,top" if args.ports == "default" else args.ports)
        if not ports:
            raise ValueError
    except ValueError:
        console.print(f"[red]Invalid port spec: {args.ports}[/red]")
        sys.exit(1)

    r = {"target": target, "ip": ip, "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
         "version": VERSION, "modules": modules}

    resolvers = [x.strip() for x in args.resolvers.split(",")] if args.resolvers else None
    runners = {
        "dns":   lambda: DNSEnumerator(target, ip).run(),
        "whois": lambda: WhoisLookup(target).run(),
        "ports": lambda: PortScanner(ip, target, ports, args.timeout, args.threads,
                                     use_nmap=args.nmap).run(),
        "subs":  lambda: SubdomainEnumerator(
            target, args.wordlist, resolvers=resolvers,
            permute=args.permute, probe=not args.no_probe).run(),
        "http":  lambda: HTTPAnalyzer(f"{target}:{web_port}" if web_port else target).run(),
        "ssl":   lambda: SSLInspector(target, web_port or 443).run(),
        "email": lambda: EmailSecurity(target).run(),
        "geo":   lambda: GeoIPLookup(ip).run(),
    }
    keys = {"subs": "subdomains"}
    for m in modules:
        try:
            r[keys.get(m, m)] = runners[m]()
        except KeyboardInterrupt:
            raise
        except Exception as e:
            console.print(f"[red]Module '{m}' crashed: {type(e).__name__}: {e}[/red]")
            r[keys.get(m, m)] = {}

    if args.scan_subs:
        if r.get("subdomains"):
            r["sub_ports"] = scan_subdomain_hosts(r["subdomains"], ip, TOP_PORTS, args.timeout,
                                                  args.threads, args.max_hosts)
        else:
            console.print("[dim]--scan-subs: no subdomains to scan (run with -m subs)[/dim]")

    r["findings"] = collect_findings(r)
    print_summary(r)
    if not args.no_report:
        save_reports(r, args.output)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold red]✗ Scan aborted by user.[/bold red]")
        sys.exit(130)

# 🤡 R3con Clown

An all-in-one reconnaissance tool for bug bounty and authorized penetration testing.
One command runs DNS, WHOIS, port scan, subdomain discovery, web fingerprinting, SSL, email security and GeoIP checks. It then gives you a list of findings plus JSON and HTML reports.

> ⚠️ **Only scan targets you own or have written permission to test.** Unauthorized scanning may be illegal in your country.

## ✨ Features

| Module | What it does |
|---|---|
| `dns`   | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, reverse DNS (PTR) and a **zone transfer (AXFR)** test |
| `whois` | Registrar, creation/expiry dates, name servers, contacts |
| `ports` | Fast **asyncio** TCP scan (all 65535 ports in seconds), smart service detection on any port (HTTP/HTTPS/SSH/FTP/TLS), optional `nmap -sV` versions; flags risky exposed services |
| `subs`  | 7 passive sources in parallel (**crt.sh, CertSpotter, HackerTarget, Anubis, AlienVault OTX, Wayback Machine, TLS SANs**) + wordlist + permutations, wildcard filtering, live HTTP probe and **subdomain takeover** detection |
| `http`  | Security headers audit, cookie flags, tech detection, page title, `robots.txt`, `security.txt` |
| `ssl`   | Certificate issuer, expiry countdown, SANs, TLS version and cipher |
| `email` | SPF, DMARC and DKIM checks for spoofing protection |
| `geo`   | IP location, ISP and ASN |

At the end you get a **Findings** table sorted by severity (HIGH / MEDIUM / LOW), plus a `.json` and a dark-themed `.html` report.

## 📦 Installation

```bash
git clone https://github.com/Kall-sec/R3con_Clown.git
cd R3con_Clown
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```
Requires Python 3.9+.

## 🚀 Usage

Interactive mode (asks for the target and modules):
```bash
python recon.py
```

Command-line mode:
```bash
python recon.py -t example.com                            # all modules
python recon.py -t example.com -m dns,subs,ssl,email      # only some modules
python recon.py -t scanme.nmap.org -m ports -p all --threads 1000   # full port range
python recon.py -t example.com -m ports -p top --nmap                 # exact versions via nmap
python recon.py -t example.com -m subs --permute --scan-subs          # deep subdomain recon
python recon.py -t example.com -w wordlist.txt -o reports/example
python recon.py -t https://example.com:8443/              # URLs and ports work too
```

| Option | Description |
|---|---|
| `-t, --target` | Domain, URL or IP |
| `-m, --modules` | `dns,whois,ports,subs,http,ssl,email,geo` or `all` (default) |
| `-p, --ports` | `1-1024`, `22,80,443`, `top` (~130 common ports) or `all` (1-65535). Default: 1-1024 + top ports |
| `--threads` | Parallel connections for port scan (default 500, max 2000) |
| `--timeout` | Port connect timeout in seconds (default 1) |
| `--nmap` | Run `nmap -sV` on open ports for exact service versions (needs nmap installed) |
| `-w, --wordlist` | Your own subdomain wordlist (e.g. SecLists `subdomains-top1million-5000.txt`) |
| `--resolvers` | DNS servers to use, e.g. `1.1.1.1,8.8.8.8` |
| `--permute` | Try variations of found names (`api` → `api-dev`, `dev-api`, `api2`…) |
| `--no-probe` | Skip checking which subdomains have a live website |
| `--scan-subs` | Also port scan the IPs of found subdomains (top ports) |
| `--max-hosts` | Max subdomain IPs to port scan (default 20) |
| `-o, --output` | Report name, writes `.json` and `.html` |
| `--no-report` | Don't save report files |
| `--no-banner` | Hide the ASCII banner |

When the target is an IP address, domain-only modules (`whois`, `subs`, `email`) are skipped automatically.

## 💡 Tips
- **Bigger wordlist = more subdomains:** `git clone https://github.com/danielmiessler/SecLists` and use `-w SecLists/Discovery/DNS/subdomains-top1million-20000.txt`
- **Fast and reliable DNS:** add `--resolvers 1.1.1.1,8.8.8.8` for large wordlists
- **Too many timeouts on a slow network?** Lower `--threads` (e.g. 200) and raise `--timeout` (e.g. 2)
- **Takeover results are hints:** always verify a "possible takeover" manually before reporting it

## 🧪 Safe practice targets
- `scanme.nmap.org`: the Nmap project allows scanning it
- Your own domains, VPS or lab machines (e.g. HackTheBox / TryHackMe VPN targets)

## Credits

😶‍🌫️ Made with love by [@Kall-sec](https://github.com/Kall-sec)

Special thanks to:
- 🕸️[@akashblackhat](https://github.com/akashblackhat) — Ideas & Feedback

> Tool developed for educational purposes only.

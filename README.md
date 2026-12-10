<div align="center">

# 🛡️ EnumRecon

### Automated Reconnaissance & Enumeration Framework

**A Python-based cybersecurity framework for structured information gathering, network scanning, and web application reconnaissance.**

<br>

<img src="EnumRecon%20profile%20picture.png" alt="EnumRecon Logo" width="250">

<br>

[![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)](#requirements)
[![Focus](https://img.shields.io/badge/Focus-Cybersecurity-red)](#features)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue)](LICENSE)

**Developed by [Karan Mondkar](https://github.com/karan-mondkar)**

</div>

---

## 📌 About EnumRecon

**EnumRecon** is a Python-based reconnaissance framework designed to automate information gathering during authorized security assessments and penetration testing.

It combines DNS enumeration, subdomain discovery, Nmap scanning, and web application enumeration into one workflow. The collected results are consolidated and used to generate a PDF report.

### 🎯 Project Objectives

- Automate common reconnaissance and enumeration tasks.
- Collect DNS and subdomain information.
- Identify open TCP ports and detected services.
- Gather useful information about web applications.
- Organize findings from different modules.
- Generate a consolidated PDF report.

---

## 🚀 Key Features

<table>
<tr>
<td width="50%">

<h3>🌐 DNS Enumeration</h3>

- A, AAAA, CNAME, TXT, MX, NS, SOA and CAA record queries.
- Nameserver discovery and IP resolution.
- Reverse DNS (PTR) lookup.
- DNS zone transfer (AXFR) testing.
- DNSSEC-related record analysis.
- IPv4 and IPv6 target support.

</td>
<td width="50%">

<h3>🔎 Subdomain Enumeration</h3>

- Search engine-based discovery.
- Certificate Transparency lookup through crt.sh.
- DNS brute-forcing with a custom wordlist.
- Subdomain permutations.
- A and AAAA record resolution.
- Potential dangling CNAME identification.

</td>
</tr>
<tr>
<td width="50%">

<h3>🖥️ Nmap Scanning</h3>

- Top 1,000 TCP port scan.
- Optional full TCP port scan.
- Service and version detection.
- Operating system detection.
- Selected Nmap NSE scripts.
- Open port collection and categorization.
- Nmap XML output parsing.

</td>
<td width="50%">

<h3>🌍 Web Enumeration</h3>

- HTTP/HTTPS accessibility checks.
- HTTP response header collection.
- Technology and CMS detection.
- HTTP security header checks.
- robots.txt and sitemap.xml discovery.
- Website link crawling.
- HTML form, parameter and JavaScript URL discovery.
- Optional directory and file enumeration.
- SSL/TLS certificate information.
- Common exposure and misconfiguration checks.

</td>
</tr>
<tr>
<td colspan="2">

<h3>📄 Automated PDF Reporting</h3>

- Consolidates results from the reconnaissance modules.
- Generates a PDF report using ReportLab.
- Displays the report location after generation.

</td>
</tr>
</table>

---

## 🏗️ Project Architecture

EnumRecon is organized into separate modules. The main program validates the target, coordinates the modules, collects their results, and calls the PDF report generator.

| Module / Component | Responsibility |
|:---|:---|
| `environment_check()` | Checks required Python libraries, wordlists, supporting files, and Nmap availability. |
| `validate_target()` | Validates domain names, website URLs, IPv4 addresses, and IPv6 addresses. |
| `DNSEnum` | Performs DNS record, nameserver, reverse DNS, AXFR, and DNSSEC-related checks. |
| `SubdomainEnum` | Discovers, resolves, and assesses potential subdomains. |
| `NmapScanner` | Scans TCP ports and gathers service, OS, and selected NSE information. |
| `WebEnum` | Performs web server, technology, content, TLS, and exposure enumeration. |
| `report_generator.py` | Generates the consolidated PDF report. |

### EnumRecon – System Workflow

<div align="center">

<h3>ENUMRECON – AUTOMATED RECONNAISSANCE FRAMEWORK</h3>
<p><b>Information Gathering &amp; Security Assessment</b></p>

<table>
<tr><td align="center"><b>START ENUMRECON</b><br><sub>Launch the main Python script</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>ENVIRONMENT &amp; REQUIREMENTS CHECK</b><br><sub>Verify dependencies, wordlists and Nmap</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>TARGET INPUT &amp; VALIDATION</b><br><sub>Accept and validate a domain, URL or IP address</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>DNS ENUMERATION – DNSEnum</b><br><sub>Collect DNS records, nameservers and DNS-related information</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>SUBDOMAIN ENUMERATION – SubdomainEnum</b><br><sub>Discover and resolve subdomains for domain targets</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>NETWORK SCANNING – NmapScanner</b><br><sub>Scan TCP ports and identify services</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>WEB ENUMERATION – WebEnum</b><br><sub>Inspect web technologies, headers, links, forms and TLS information</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>RESULT CONSOLIDATION</b><br><sub>Collect results returned by the modules</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>AUTOMATED PDF REPORT GENERATION</b><br><sub>Generate a consolidated reconnaissance report</sub></td></tr>
<tr><td align="center">↓</td></tr>
<tr><td align="center"><b>RECONNAISSANCE COMPLETED</b></td></tr>
</table>

</div>

### Core Modules

| **DNSEnum** | **SubdomainEnum** |
|:---|:---|
| DNS information gathering | Subdomain discovery and resolution |

| **NmapScanner** | **WebEnum** |
|:---|:---|
| Network and service scanning | Web application enumeration |

### Final Output

| **Terminal Summary** | **PDF Report** |
|:---|:---|
| Module execution status | Consolidated reconnaissance findings |

### Why Modular Reconnaissance?

Each module is responsible for a specific information-gathering task. The main program coordinates their execution and consolidates the results. This structure keeps the project organized and makes individual components easier to maintain and extend.

---

## 🛠️ Technologies Used

| Technology | Purpose |
|:---|:---|
| Python | Core framework and workflow |
| Nmap | TCP port scanning and service detection |
| dnspython | DNS queries and enumeration |
| Requests | HTTP communication |
| BeautifulSoup | HTML parsing and link extraction |
| ReportLab | PDF report generation |
| Socket | Network and TLS connections |
| SSL | SSL/TLS certificate analysis |
| XML ElementTree | Nmap XML and sitemap parsing |

---

## 📂 Project Structure

```text
EnumRecon/
│
├── enum_recon_main.py             # Main application and reconnaissance modules
├── report_generator.py            # PDF report generation
│
├── subdomains.txt                 # Subdomain enumeration wordlist
├── web_wordlist.txt               # Web directory and file enumeration wordlist
│
├── EnumRecon profile picture.png  # Project logo
│
├── README.md                      # Project documentation
├── LICENSE                        # Apache License 2.0
├── .gitignore                     # Git ignored files
└── .gitattributes                 # Git file handling configuration
```

---

## ⚙️ Requirements

Before running EnumRecon, make sure you have:

- Python 3 installed.
- Nmap installed and accessible through the system PATH.
- Internet connectivity for external reconnaissance sources.
- Required Python libraries.
- Project wordlists in the project directory.

### Required Python Libraries

- `dnspython`
- `requests`
- `beautifulsoup4`
- `reportlab`

---

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/karan-mondkar/EnumRecon.git
```

### 2. Navigate to the Project Directory

```bash
cd EnumRecon
```

### 3. Create a Virtual Environment (Recommended)

**Windows:**

```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / Kali Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Python Dependencies

```bash
pip install dnspython requests beautifulsoup4 reportlab
```

### 5. Install Nmap

**Kali Linux / Debian-based systems:**

```bash
sudo apt update
sudo apt install nmap
```

**Windows:**

Download Nmap from the [official Nmap download page](https://nmap.org/download.html) and ensure it is available through the system PATH.

### 6. Verify Project Files

Make sure these files are present:

| File | Purpose |
|:---|:---|
| `subdomains.txt` | Wordlist for subdomain discovery |
| `web_wordlist.txt` | Wordlist for web directory and file enumeration |
| `report_generator.py` | PDF report generation component |

The environment checker verifies the required libraries, wordlists, and Nmap availability before the main workflow starts.

---

## ▶️ Usage

Start EnumRecon using the main Python script.

**Windows:**

```bash
python enum_recon_main.py
```

**Linux / Kali Linux:**

```bash
python3 enum_recon_main.py
```

### Enter a Target

When prompted, enter a domain name, website URL, or IP address.

**Domain:**

```text
example.com
```

**Website URL:**

```text
https://example.com
```

**IPv4 address:**

```text
192.0.2.10
```

**IPv6 address:**

```text
2001:db8::1
```

The target is validated before the reconnaissance workflow begins. The examples above are illustrative; use only authorized targets.

---

## ⚙️ Configuration

The main workflow currently uses the following settings:

| Setting | Current Default | Description |
|:---|:---|:---|
| Full TCP port scan | Disabled | When enabled, scans the full TCP port range. |
| Directory enumeration | Disabled | When enabled, performs wordlist-based web path discovery. |
| Maximum crawler pages | 10 | Limits the number of pages visited by the web crawler. |
| HTTP request timeout | 8 seconds | Maximum wait time for an HTTP request. |

Full TCP scanning and directory enumeration are optional and are currently disabled in the main workflow. They can be enabled through the corresponding function arguments in the source code.

---

## 📄 Output & Reporting

After the workflow completes, EnumRecon:

- Displays the execution status of each module in the terminal.
- Collects the results returned by the reconnaissance modules.
- Generates a consolidated PDF report using `report_generator.py`.
- Displays the generated report path in the terminal.

---

## ⚠️ Limitations

- Subdomain discovery depends on external sources, DNS responses, and wordlist coverage.
- Search engine and Certificate Transparency results may include inactive or outdated subdomains.
- Potential dangling CNAME records are indicators and do not confirm a successful takeover.
- Nmap scanning is TCP-focused; comprehensive UDP scanning is not implemented.
- OS detection and service identification may be incomplete or inaccurate.
- Web crawling is limited to 10 pages by default and stays within the target hostname.
- Directory enumeration is optional and disabled in the main workflow.
- Security-header checks assess header presence and basic values, not the complete security quality of each policy.
- SSL/TLS analysis gathers connection and certificate information; it is not a complete TLS audit.
- Exposure and misconfiguration findings require manual verification.

---

## 🔐 Security & Responsible Usage

EnumRecon is intended for educational purposes and authorized cybersecurity assessments.

- Use the framework only on systems you own or have explicit permission to assess.
- DNS queries, TCP scans, and HTTP requests may be logged by target infrastructure.
- Do not use the framework for unauthorized scanning, disruption, exploitation, or access.
- Treat results as reconnaissance findings and potential security indicators, not confirmed vulnerabilities.
- Manually verify findings before drawing security conclusions.

---

## ⚠️ Disclaimer

The developer is not responsible for unauthorized use or misuse of this tool. Users are responsible for ensuring they have appropriate permission before performing reconnaissance against any domain, network, IP address, or web application.

---

<div align="center">

## 👨‍💻 Developer

### Karan Mondkar

**Cybersecurity | Ethical Hacking | Python**

[![GitHub](https://img.shields.io/badge/GitHub-karan--mondkar-181717?logo=github)](https://github.com/karan-mondkar)

**EnumRecon – Automated Reconnaissance & Enumeration Framework**

⭐ If you find this project useful, consider exploring the repository!

</div>

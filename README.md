# EnumRecon – Automated Reconnaissance Framework

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/Focus-Cybersecurity-red" alt="Cybersecurity">
  <img src="https://img.shields.io/badge/Status-Active%20Development-orange" alt="Status">
</p>

**EnumRecon** is a Python-based cybersecurity reconnaissance framework designed to automate information gathering and enumeration during authorized security assessments and penetration testing.

It integrates multiple reconnaissance techniques into a single workflow, helping cybersecurity professionals and learners collect information about target domains, IP addresses, and web applications.

The framework combines DNS enumeration, subdomain discovery, network scanning, service detection, and web application enumeration. It also generates a consolidated PDF report containing the collected results.

---

## Table of Contents

- [Features](#features)
- [Project Architecture](#project-architecture)
- [Technologies Used](#technologies-used)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Output](#output)
- [Security and Responsible Usage](#security-and-responsible-usage)
- [Limitations](#limitations)
- [Future Improvements](#future-improvements)
- [Project Purpose](#project-purpose)

---

## Features

### 1. DNS Enumeration

- DNS record enumeration (A, AAAA, CNAME, TXT, MX, NS, SOA, and CAA).
- Nameserver enumeration and resolution.
- Reverse DNS lookup.
- DNS zone transfer testing (AXFR).
- DNSSEC-related record analysis.
- IPv4 and IPv6 support.

### 2. Subdomain Enumeration

- Search engine-based subdomain discovery.
- Certificate Transparency lookup using crt.sh.
- DNS subdomain brute-forcing using a custom wordlist.
- Subdomain permutation and discovery.
- Subdomain DNS resolution.
- Potential dangling CNAME identification for subdomain takeover assessment.

### 3. Nmap Scanning

- Common TCP port scanning (top 1,000 ports).
- Optional full TCP port scanning (1–65535).
- Service and version detection.
- Operating system detection.
- Selected Nmap Scripting Engine (NSE) enumeration.
- Open port collection and categorization.
- Structured Nmap XML result parsing.

### 4. Web Enumeration

- Website accessibility checks.
- HTTP response header enumeration.
- Web technology and CMS detection.
- HTTP security header analysis.
- robots.txt and sitemap.xml discovery.
- Website link crawling.
- HTML form and parameter collection.
- JavaScript file discovery.
- Directory and file enumeration using a custom wordlist.
- SSL/TLS certificate and connection analysis.
- Common web exposure and misconfiguration checks.

### 5. Automated PDF Reporting

- Collects results from multiple reconnaissance modules.
- Combines findings into a PDF report.
- Provides a consolidated record of the reconnaissance process.

---

## Project Architecture

EnumRecon is organized into independent modules that work together to perform reconnaissance.

| Module | Description |
|---|---|
| **DNSEnum** | Performs DNS information gathering and analysis. |
| **SubdomainEnum** | Discovers and resolves subdomains. |
| **NmapScanner** | Identifies open ports, services, and possible operating systems. |
| **WebEnum** | Performs web application reconnaissance and enumeration. |
| **Report Generator** | Generates a PDF report from collected results. |

### Workflow

1. Target configuration and validation.
2. Environment and dependency verification.
3. DNS enumeration.
4. Subdomain enumeration (for domain targets).
5. Nmap scanning and service enumeration.
6. Web application enumeration.
7. Consolidation of collected results.
8. Automated PDF report generation.

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Nmap | Network scanning and service detection |
| dnspython | DNS queries and enumeration |
| Requests | HTTP communication |
| BeautifulSoup | HTML parsing and link extraction |
| ReportLab | PDF report generation |
| Socket | Network and TLS connections |
| SSL | SSL/TLS certificate analysis |
| XML ElementTree | Nmap XML and sitemap parsing |

---

## Requirements

Before running EnumRecon, make sure you have:

- Python installed.
- Nmap installed and accessible through the system PATH.
- Internet connectivity for external reconnaissance sources.
- Required Python libraries.
- The project wordlists.

### Required Python Libraries

- dnspython
- requests
- beautifulsoup4
- reportlab

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/EnumRecon.git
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

Download and install Nmap from its official website:

https://nmap.org/download.html

Make sure Nmap is accessible through the system PATH.

### 6. Verify Project Files

Ensure the following files are available in the project directory:

| File | Purpose |
|---|---|
| `subdomains.txt` | Subdomain enumeration wordlist |
| `web_wordlist.txt` | Web directory and file enumeration wordlist |
| `report_generator.py` | PDF report generation module |

The environment checker verifies the required Python libraries, wordlists, and Nmap installation before starting the main workflow.

---

## Usage

Start EnumRecon using your main Python entry-point file:

**Windows:**

```bash
python enum_recon_main.py
```

**Linux / Kali Linux:**

```bash
python3 enum_recon_main.py
```

Replace `enum_recon_main.py` with the actual filename of your main Python script.

### Enter a Target

When prompted, provide a domain name, website URL, or IP address.

**Example domain:**

```text
example.com
```

**Example website:**

```text
https://example.com
```

**Example IPv4 address:**

```text
192.0.2.10
```

**Example IPv6 address:**

```text
2001:db8::1
```

EnumRecon validates the target and begins the reconnaissance workflow.

**Note:** The examples above are illustrative. Use targets you own or have explicit authorization to assess.

---

## Configuration

EnumRecon currently supports optional scanning settings within its implementation.

| Setting | Default | Description |
|---|---|---|
| Full TCP port scan | Disabled | Enables scanning of all TCP ports when activated. |
| Directory enumeration | Disabled | Enables wordlist-based web directory discovery when activated. |
| Maximum crawler pages | 10 | Limits the number of pages visited by WebEnum. |
| HTTP request timeout | 8 seconds | Sets the HTTP request timeout. |

The current main workflow calls Nmap scanning with full port scanning disabled and WebEnum with directory enumeration disabled.

These options can be changed in the main program when required.

---

## Output

After completing the reconnaissance workflow, EnumRecon:

- Displays module execution summaries in the terminal.
- Collects results from individual enumeration modules.
- Generates a PDF report using the collected information.

The generated report path is displayed in the terminal after report generation.

---

## Security and Responsible Usage

EnumRecon is developed for educational purposes and authorized cybersecurity assessments.

- Use this tool only against systems that you own or have explicit permission to test.
- Some features perform active reconnaissance, including DNS queries, TCP connection attempts, and HTTP requests.
- These activities may be logged or detected by the target's security infrastructure.
- Do not use EnumRecon for unauthorized scanning, disruption, exploitation, or access to systems and data without permission.
- The results produced by EnumRecon are reconnaissance findings and potential security indicators. They should be manually verified before being treated as confirmed vulnerabilities.

---

## Limitations

- Subdomain discovery depends on available external sources, DNS responses, and wordlist quality.
- Search engine and Certificate Transparency results may include inactive or outdated subdomains.
- Nmap scanning currently focuses on TCP ports; comprehensive UDP scanning is not implemented.
- Service and technology identification may be incomplete or inaccurate.
- Web crawling is limited to a maximum of 10 visited pages by default.
- Directory enumeration is optional and depends on the supplied wordlist.
- SSL/TLS analysis examines the negotiated connection and certificate rather than performing a complete TLS audit.
- Potential exposure and misconfiguration findings require manual verification.

---

## Future Improvements

Potential areas for further development include:

- Advanced UDP scanning.
- Improved subdomain discovery techniques.
- Wildcard DNS detection.
- Enhanced subdomain takeover validation.
- Advanced web technology fingerprinting.
- JavaScript analysis and API endpoint discovery.
- Improved directory enumeration and soft-404 detection.
- Expanded SSL/TLS security assessment.
- Improved vulnerability intelligence and finding classification.
- Enhanced PDF reporting and risk prioritization.
- Improved scanning performance and configuration options.

---

## Project Purpose

EnumRecon was developed to bring multiple reconnaissance and enumeration techniques together in one Python-based framework.

The project focuses on simplifying information gathering, reducing repetitive manual work, and providing a structured approach to understanding a target's external attack surface.

It also serves as a practical learning project for exploring Python development, network security, DNS, Nmap, HTTP protocols, and web application reconnaissance.

---

<p align="center">
  <b>Developed with Python | Cybersecurity | Network Reconnaissance | Web Enumeration</b>
</p>
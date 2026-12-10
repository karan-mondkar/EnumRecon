# EnumRecon – Automated Reconnaissance Framework

<p align="center">
  <img src="EnumRecon%20profile%20picture.png" alt="EnumRecon Logo" width="250">
</p>

<h3 align="center">Automated Reconnaissance Framework</h3>

<p align="center">
  A Python-based framework for automated cybersecurity reconnaissance and information gathering.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/Focus-Cybersecurity-red" alt="Cybersecurity">
  <img src="https://img.shields.io/badge/License-Apache%202.0-green" alt="License">
</p>

---

## About EnumRecon

**EnumRecon** is a Python-based cybersecurity reconnaissance framework designed to automate information gathering and enumeration during authorized security assessments and penetration testing.

It integrates multiple reconnaissance techniques into a single workflow, helping cybersecurity professionals and learners collect information about target domains, IP addresses, and web applications.

The framework combines DNS enumeration, subdomain discovery, network scanning, service detection, and web application enumeration. It also generates a consolidated PDF report containing the collected results.

---

## Table of Contents

- [Features](#features)
- [Project Architecture](#project-architecture)
- [System Workflow](#enumrecon--system-workflow)
- [Workflow Diagram](#workflow-diagram)
- [Technologies Used](#technologies-used)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Output](#output)
- [Security and Responsible Usage](#security-and-responsible-usage)
- [Limitations](#limitations)
- [Future Improvements](#future-improvements)
- [License](#license)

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

---

## EnumRecon – System Workflow

### ENUMRECON – AUTOMATED RECONNAISSANCE FRAMEWORK

**Automated Information Gathering & Security Assessment**

| Workflow Stage | Description |
|---|---|
| **ENVIRONMENT & REQUIREMENTS CHECK** | Verifies Python dependencies, required wordlists, supporting files, and Nmap availability. |
| ↓ | |
| **TARGET INPUT & VALIDATION** | Accepts a domain, website URL, IPv4 address, or IPv6 address and validates the target. |
| ↓ | |
| **DNS ENUMERATION – DNSEnum** | Collects DNS records, nameserver information, reverse DNS details, zone transfer results, and DNSSEC-related information. |
| ↓ | |
| **SUBDOMAIN DISCOVERY – SubdomainEnum** | Discovers subdomains using search engines, Certificate Transparency, DNS brute-forcing, and permutations. Runs for domain targets. |
| ↓ | |
| **NETWORK SCANNING – NmapScanner** | Performs TCP port scanning, service detection, OS detection, and selected NSE script scanning. |
| ↓ | |
| **WEB APPLICATION ENUMERATION – WebEnum** | Examines HTTP headers, technologies, security headers, website links, forms, SSL/TLS information, and potential exposures. |
| ↓ | |
| **RESULT CONSOLIDATION** | Collects and organizes the results returned by the reconnaissance modules. |
| ↓ | |
| **AUTOMATED PDF REPORT GENERATION** | Uses ReportLab to generate a consolidated PDF report containing the reconnaissance findings. |

### Core Modules

| **DNSEnum** | **SubdomainEnum** |
|---|---|
| DNS information gathering | Subdomain discovery |

| **NmapScanner** | **WebEnum** |
|---|---|
| Network and service scanning | Web application enumeration |

### Final Output

| **Terminal Execution Summary** | **Consolidated PDF Report** |
|---|---|
| Module execution results | Structured reconnaissance findings |

### Why Modular Reconnaissance?

EnumRecon separates reconnaissance into dedicated modules, each responsible for a specific information-gathering task. The main program coordinates their execution and consolidates the collected results into a single PDF report.

This modular approach makes the framework easier to understand, maintain, extend, and improve.

---

## Workflow Diagram

The following diagram illustrates how the different components of EnumRecon interact during the reconnaissance process.

```mermaid
flowchart TD
    A["Start EnumRecon"] --> B["Environment & Requirements Check"]
    B --> C["Target Input & Validation"]
    C --> D["DNS Enumeration - DNSEnum"]
    D --> E{"Is target a domain?"}
    E -->|Yes| F["Subdomain Discovery - SubdomainEnum"]
    E -->|No| G["Nmap Scanning - NmapScanner"]
    F --> G
    G --> H["Web Enumeration - WebEnum"]
    H --> I["Result Consolidation"]
    I --> J["Automated PDF Report Generation"]
    J --> K["Final Results"]

    classDef start fill:#123047,stroke:#00d4ff,color:#ffffff
    classDef process fill:#172b45,stroke:#168cff,color:#ffffff
    classDef decision fill:#49316b,stroke:#bb86fc,color:#ffffff
    classDef output fill:#124c3b,stroke:#36d399,color:#ffffff

    class A start
    class B,C,D,F,G,H,I process
    class E decision
    class J,K output
```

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

## Project Structure

The EnumRecon repository contains the main reconnaissance framework, PDF report generator, supporting wordlists, and project documentation.

```text
EnumRecon/
│
├── enum_recon_main.py       # Main application and reconnaissance modules
├── report_generator.py     # PDF report generation
│
├── subdomains.txt          # Subdomain enumeration wordlist
├── web_wordlist.txt        # Web directory enumeration wordlist
│
├── EnumRecon profile picture.png  # Project logo
│
├── README.md               # Project documentation
├── LICENSE                 # Apache License 2.0
├── .gitignore              # Git ignored files
└── .gitattributes          # Git file handling configuration
```

### Important Files

| File | Description |
|---|---|
| `enum_recon_main.py` | Main entry point containing the reconnaissance workflow and core modules. |
| `report_generator.py` | Generates consolidated PDF reports. |
| `subdomains.txt` | Provides words for DNS-based subdomain discovery. |
| `web_wordlist.txt` | Provides paths for web directory and file enumeration. |
| `EnumRecon profile picture.png` | Project logo displayed in the README. |
| `README.md` | Contains project information, features, installation, and usage instructions. |
| `LICENSE` | Defines the project's Apache License 2.0 terms. |
| `.gitignore` | Specifies files and folders excluded from Git tracking. |
| `.gitattributes` | Defines Git attributes for repository files. |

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

Start EnumRecon using the main Python entry-point file.

**Windows:**

```bash
python enum_recon_main.py
```

**Linux / Kali Linux:**

```bash
python3 enum_recon_main.py
```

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

## License

This project is licensed under the **Apache License 2.0**.

See the [LICENSE](LICENSE) file for more information.

---

<p align="center">
  <b>EnumRecon</b><br>
  Automated Reconnaissance Framework<br><br>
  Developed with Python | Cybersecurity | Network Reconnaissance
</p>

# ==========================================================
# ENUMRECON - ENVIRONMENT AND REQUIREMENTS CHECK
# ==========================================================
from urllib.parse import urlsplit
import argparse
import sys
import shutil
import subprocess
import importlib.util
from pathlib import Path
def parse_arguments():

    parser = argparse.ArgumentParser(
        description="EnumRecon - Automated Reconnaissance Framework"
    )
    parser.add_argument(
    "--directory-enum",
    action="store_true",
    help="Enable web directory and file enumeration"
)

    parser.add_argument(
        "--subdomain",
        metavar="FILE",
        help="Custom wordlist for subdomain enumeration"
    )

    parser.add_argument(
        "--web-wordlist",
        metavar="FILE",
        help="Custom wordlist for web directory enumeration"
    )

    return parser.parse_args()


def resolve_wordlist_path(custom_path, default_name):

    BASE_DIR = Path(__file__).resolve().parent

    if custom_path:

        path = Path(custom_path).expanduser()

        if not path.is_absolute():
            path = Path.cwd() / path

    else:

        path = BASE_DIR / default_name

    return path.resolve()



def environment_check(
    subdomain_wordlist,
    web_wordlist,
    directory_enum):    

    BASE_DIR = Path(__file__).resolve().parent

    print("\n" + "=" * 60)
    print("          ENUMRECON - SYSTEM REQUIREMENTS CHECK")
    print("=" * 60)

    # ------------------------------------------------------
    # 1. PYTHON LIBRARY CHECK
    # ------------------------------------------------------

    print("\n[+] Checking Python Libraries")
    print("-" * 50)

    required_libraries = {
        "dns": "dnspython",
        "requests": "requests",
        "bs4": "beautifulsoup4",
        "reportlab": "reportlab"
    }

    missing_libraries = []

    for import_name, package_name in required_libraries.items():

        if importlib.util.find_spec(import_name) is not None:
            print(f"[+] {package_name}: Installed")
        else:
            print(f"[!] {package_name}: Missing")
            missing_libraries.append(package_name)

    if missing_libraries:

        print("\n[!] Missing Python libraries detected.")

        choice = input("[?] Install missing libraries? (y/n): ").strip().lower()

        if choice != "y":
            print("[!] Installation skipped.")
            return False

        try:
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "install",
                    *missing_libraries
                ],
                check=True
            )

            print("\n[+] Library installation completed.")

        except subprocess.CalledProcessError:
            print("\n[!] Library installation failed.")
            return False

        # Verify installation
        for import_name in required_libraries:

            if importlib.util.find_spec(import_name) is None:
                print(f"[!] {import_name}: Installation verification failed.")
                return False

        print("[+] All required libraries are ready.")

    # ------------------------------------------------------
    # 2. REQUIRED FILE CHECK
    # ------------------------------------------------------

    print("\n[+] Checking Required Project Files")
    print("-" * 50)

    required_files = {
    "Subdomain Wordlist": subdomain_wordlist
}

    if directory_enum:
        required_files["Web Enumeration Wordlist"] = web_wordlist

    for file_name, file_path in required_files.items():

        if file_path.is_file():
            print(f"[+] {file_name}: Found")
            print(f"    Location: {file_path}")

        else:
            print(f"[!] {file_name}: Missing")
            print(f"    Expected: {file_path}")
            return False

    for file_name, file_path in required_files.items():

        if file_path.is_file():
            print(f"[+] {file_name}: Found")
            print(f"    Location: {file_path}")

        else:
            print(f"[!] {file_name}: Missing")
            print(f"    Expected: {file_path}")
            return False



    # ------------------------------------------------------
    # 3. EXTERNAL TOOL CHECK
    # ------------------------------------------------------

    print("\n[+] Checking External Tools")
    print("-" * 50)

    nmap_path = shutil.which("nmap")

    if nmap_path:
        print("[+] Nmap: Installed")
        print(f"    Location: {nmap_path}")
    else:
        print("[!] Nmap: Not found")
        print("[!] Please install Nmap before running EnumRecon.")
        return False

    # ------------------------------------------------------
    # 4. IMPORT REQUIRED LIBRARIES
    # ------------------------------------------------------

    print("\n[+] Loading Required Libraries")
    print("-" * 50)

    try:

        global dns, requests, ipaddress, re, os, ssl
        global socket, time, ET, BeautifulSoup
        global urlparse, parse_qs, unquote
        global urljoin, urlunparse, datetime


        import dns
        import dns.resolver
        import dns.reversename
        import dns.query
        import dns.zone
        import dns.flags
        import dns.rdatatype
        import dns.message

        import requests
        import ipaddress
        import re
        import os
        import ssl
        import socket
        import time
        import xml.etree.ElementTree as ET

        from urllib.parse import (
            urlparse,
            parse_qs,
            unquote,
            urljoin,
            urlunparse
        )

        from bs4 import BeautifulSoup
        from datetime import datetime

        print("[+] All required libraries loaded successfully.")

    except Exception as error:

        print(f"\n[!] Library loading failed: {error}")
        return False


    required_files = {
    "Subdomain Wordlist": subdomain_wordlist
}

    if directory_enum:
        required_files["Web Enumeration Wordlist"] = web_wordlist
    # ------------------------------------------------------
    # 5. FINAL STATUS
    # ------------------------------------------------------

    print("\n" + "=" * 60)
    print("          ENVIRONMENT CHECK SUMMARY")
    print("=" * 60)

    print("[OK] Python Libraries")
    print("[OK] Required Project Files")
    print("[OK] External Tools")
    print("[OK] Library Imports")

    print("\n[+] All environment checks passed!")
    print("[+] EnumRecon is ready to start.")
    print("=" * 60)




    return True






class DNSEnum:

    def __init__(self, target):

        self.target = target.strip().lower().rstrip(".")

        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 3
        self.resolver.lifetime = 5

        self.zone = None

        try:
            ipaddress.ip_address(self.target)

            # IP targets use reverse DNS, not zone discovery.
            return

        except ValueError:
            pass

        try:
            zone_name = dns.resolver.zone_for_name(
                self.target,
                resolver=self.resolver
            )

            self.zone = zone_name.to_text().rstrip(".")
        except dns.exception.DNSException as error:

            print(f"[!] Unable to discover DNS zone: {error}")
            self.zone = None


        
    def dns_records(self):

        print("\n" + "=" * 60)
        print("           DNS RECORD ENUMERATION")
        print("=" * 60)

        print(f"\n[+] Target Host : {self.target}")
        print(f"[+] DNS Zone    : {self.zone}")

        # Each record type is queried against the appropriate name
        record_queries = {
            "A": self.target,
            "AAAA": self.target,
            "CNAME": self.target,
            "TXT": self.target
        }

        if self.zone:
            record_queries.update({
                "TXT_ZONE": self.zone,
                "MX": self.zone,
                "NS": self.zone,
                "SOA": self.zone,
                "CAA": self.zone
            })
      

        results = {}

        for record_type, query_name in record_queries.items():

            display_type = (
                "TXT (ZONE)" if record_type == "TXT_ZONE"
                else record_type
            )

            actual_type = "TXT" if record_type == "TXT_ZONE" else record_type

            print(f"\n[*] Checking {display_type} Records")
            print(f"[*] Query Name: {query_name}")
            print("-" * 45)

            try:

                answers = self.resolver.resolve(
                    query_name,
                    actual_type,
                    lifetime=5,
                    search=False
                )

                records = []

                for answer in answers:

                    record = answer.to_text()
                    records.append(record)

                    print(f"[+] {record}")

                results[record_type] = records

                if not records:
                    print("[-] No records found.")

            except dns.resolver.NoAnswer:

                print("[-] No records found.")
                results[record_type] = []

            except dns.resolver.NXDOMAIN:

                print("[!] Queried domain does not exist.")
                results[record_type] = []

            except dns.resolver.NoNameservers:

                print("[!] No nameservers available.")
                results[record_type] = []

            except dns.resolver.LifetimeTimeout:

                print("[!] DNS query timed out.")
                results[record_type] = []

            except dns.exception.DNSException as error:

                print(f"[!] DNS Error: {error}")
                results[record_type] = []

        print("\n" + "=" * 60)
        print("[+] DNS Record Enumeration Completed")
        print("=" * 60)

        return results

    def nameserver_enum(self):

        print("\n" + "=" * 60)
        print("             NAMESERVER ENUMERATION")
        print("=" * 60)
        print(f"\n[+] Target Host : {self.target}")
        print(f"[+] DNS Zone    : {self.zone}")

        if not self.zone:
            print("[!] Cannot enumerate nameservers without a discovered DNS zone.")
            return {}

        nameservers = []



        try:

            answers = self.resolver.resolve(
                self.zone,
                "NS",
                lifetime=5,
                search=False
            )

            nameservers = [
                str(answer.target).rstrip(".")
                for answer in answers
            ]

        except dns.exception.DNSException as error:

            print(f"\n[!] Unable to retrieve nameservers: {error}")
            return {}

        results = {}

        print(f"\n[+] Nameservers Found: {len(nameservers)}")

        for ns in nameservers:

            print("\n" + "-" * 50)
            print(f"[+] Nameserver: {ns}")

            ns_data = {
                "IPv4": [],
                "IPv6": [],
                "authoritative": None
            }

            # Resolve nameserver IP addresses
            for record_type in ["A", "AAAA"]:

                key = "IPv4" if record_type == "A" else "IPv6"

                try:

                    answers = self.resolver.resolve(
                        ns,
                        record_type,
                        lifetime=5,
                        search=False
                    )

                    for answer in answers:

                        address = answer.to_text()
                        ns_data[key].append(address)

                        print(f"[+] {record_type}: {address}")

                except dns.exception.DNSException as error:

                    print(f"[-] {record_type} lookup unavailable: {error}")

            # Directly check the authoritative answer flag
            addresses = ns_data["IPv4"] + ns_data["IPv6"]

            authority_checks = []

            for address in addresses:

                try:

                    query = dns.message.make_query(
                        self.zone,
                        dns.rdatatype.SOA
                    )

                    response = dns.query.udp(
                        query,
                        address,
                        timeout=5
                    )

                    is_authoritative = bool(
                        response.flags & dns.flags.AA
                    )

                    authority_checks.append(is_authoritative)

                    print(
                        f"[+] Authoritative response from {address}: "
                        f"{'Yes' if is_authoritative else 'No'}"
                    )

                except (dns.exception.DNSException, OSError) as error:

                    print(
                        f"[!] Authority check failed for {address}: {error}"
                    )

            if authority_checks:

                ns_data["authoritative"] = any(authority_checks)

            else:

                print("[-] Authoritative status could not be determined.")

            results[ns] = ns_data

        print("\n" + "=" * 60)
        print("[+] Nameserver Enumeration Completed")
        print("=" * 60)

        return results


    def reverse_dns(self):

        print("\n" + "=" * 60)
        print("              REVERSE DNS LOOKUP")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")

        results = {
            "target": self.target,
            "IP Version": None,
            "PTR Records": []
        }

        try:

            # Validate IPv4 or IPv6 address
            ip = ipaddress.ip_address(self.target)

            results["IP Version"] = f"IPv{ip.version}"

            print(f"[+] IP Version: IPv{ip.version}")

            # Convert IP into reverse DNS query name
            reverse_name = dns.reversename.from_address(
                str(ip)
            )

            print(f"[+] Reverse Query: {reverse_name}")

            # Perform PTR lookup
            answers = self.resolver.resolve(
                reverse_name,
                "PTR",
                lifetime=5,
                search=False
            )

            print("\n[+] PTR Records Found:")
            print("-" * 40)

            for answer in answers:

                hostname = str(answer.target).rstrip(".")

                results["PTR Records"].append(hostname)

                print(f"[+] Hostname: {hostname}")

            print(f"\n[+] Total PTR Records: {len(results['PTR Records'])}")

        except ValueError:

            print("\n[!] Invalid IP address.")
            print("[!] Reverse DNS requires an IPv4 or IPv6 address.")

        except dns.resolver.NXDOMAIN:

            print("\n[-] No reverse DNS domain exists.")

        except dns.resolver.NoAnswer:

            print("\n[-] No PTR records found for this IP.")

        except dns.resolver.NoNameservers:

            print("\n[!] No DNS nameservers available.")

        except dns.exception.Timeout:

            print("\n[!] DNS query timed out.")

        except dns.exception.DNSException as e:

            print(f"\n[!] DNS Error: {e}")

        print("\n" + "=" * 60)
        print("[+] Reverse DNS Lookup Completed")
        print("=" * 60)

        return results
        

    def zone_transfer(self):

        print("\n" + "=" * 60)
        print("             DNS ZONE TRANSFER CHECK")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")

        results = {
            "target": self.target,
            "zone": self.zone,
            "nameservers": {},
            "axfr_accepted": False,
            "status": "INCONCLUSIVE"
        }

        if not self.zone:
            print("[!] Zone transfer skipped: DNS zone could not be identified.")
            return results


        

        # AXFR requires a DNS zone name
        try:
            ipaddress.ip_address(self.target)

            print("\n[!] Zone transfer requires a domain name.")
            return results

        except ValueError:
            pass

        # Retrieve nameservers
        try:

            answers = self.resolver.resolve(
            self.zone,
            "NS",
            lifetime=5,
            search=False
        )

            nameservers = [
                str(answer.target).rstrip(".")
                for answer in answers
            ]

        except dns.exception.DNSException as e:

            print(f"\n[!] Unable to retrieve nameservers: {e}")
            return results

        print(f"\n[+] Nameservers Found: {len(nameservers)}")

        # Test each nameserver
        for ns in nameservers:

            print("\n" + "-" * 50)
            print(f"[*] Testing Nameserver: {ns}")

            try:

                # Attempt AXFR against the nameserver
                transfer = dns.query.xfr(
                where=ns,
                zone=self.zone,
                timeout=5,
                lifetime=10
            )

                zone = dns.zone.from_xfr(transfer)

                if zone is None:
                    print("[-] No zone data returned.")
                    results["nameservers"][ns] = {
                        "status": "FAILED",
                        "records": []
                    }
                    continue

                records = []

                print("\n[!] Zone Transfer Successful!")
                print("[+] Retrieved DNS Records:\n")

                for name, node in zone.nodes.items():

                    for rdataset in node.rdatasets:

                        record = (
                            f"{name.to_text()}\t"
                            f"{rdataset.ttl}\t"
                            f"{dns.rdatatype.to_text(rdataset.rdtype)}\t"
                            f"{rdataset.to_text()}"
                        )

                        records.append(record)
                        print(f"[+] {record}")

                results["nameservers"][ns] = {
                    "status": "SUCCESS",
                    "records": records
                }

                results["axfr_accepted"] = True
                results["status"] = "SUCCESS"
            except dns.exception.Timeout:

                print("[-] Connection timed out.")

                results["nameservers"][ns] = {
                    "status": "TIMEOUT",
                    "records": []
                }

            except (dns.exception.DNSException, OSError) as e:

                print(f"[-] Zone transfer unsuccessful: {e}")

                results["nameservers"][ns] = {
                    "status": "FAILED",
                    "records": [],
                    "error": str(e)
                }

        print("\n" + "=" * 60)

        if results["axfr_accepted"]:
            print("[!] AXFR ACCEPTED BY AT LEAST ONE NAMESERVER")
            print("[!] Review whether this transfer was authorized.")
        else:
            results["status"] = "NOT_ACCEPTED"
            print("[+] No successful zone transfers detected.")

        print("[+] Zone Transfer Check Completed")
        print("=" * 60)

        return results


    def dnssec_analysis(self):

        print("\n" + "=" * 60)
        print("                 DNSSEC ANALYSIS")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")

        results = {
            "target": self.target,
            "records": {},
            "dnskey_detected": False,
            "ds_detected": False,
            "rrsig_detected": False,
            "ad_flag": None,
            "status": "INCONCLUSIVE"
        }

        # DNSSEC analysis requires a domain
        try:
            ipaddress.ip_address(self.target)

            print("\n[!] DNSSEC analysis requires a domain name.")
            return results

        except ValueError:
            pass

        if not self.zone:
            print("[!] DNSSEC analysis skipped: DNS zone unavailable.")
            results["status"] = "INCONCLUSIVE"
            return results

        # Create a dedicated DNSSEC-enabled resolver 
        


        # Create a dedicated DNSSEC-enabled resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 5

        resolver.use_edns(
            edns=0,
            ednsflags=dns.flags.DO,
            payload=1232
        )

        # DNSSEC record types
        record_types = [
            "DNSKEY",
            "DS",
            "RRSIG",
            "NSEC",
            "NSEC3",
            "CDS",
            "CDNSKEY"
        ]

        print("\n[*] Checking DNSSEC Records")
        print("-" * 45)
        essential_query_failures = []
        for record_type in record_types:

            try:

                answers = resolver.resolve(
                self.zone,
                record_type,
                lifetime=5,
                search=False
            )

                records = [
                    answer.to_text()
                    for answer in answers
                ]

                results["records"][record_type] = records

                print(f"\n[+] {record_type} Records Found: {len(records)}")

                for record in records:
                    print(f"    {record}")

            except dns.resolver.NoAnswer:

                results["records"][record_type] = []
                print(f"\n[-] No {record_type} records found.")

            except dns.resolver.NXDOMAIN:

                print("\n[!] Domain does not exist.")
                results["status"] = "DOMAIN_NOT_FOUND"
                return results
            except dns.exception.DNSException as e:

                results["records"][record_type] = []

                if record_type in ("DNSKEY", "RRSIG"):
                    essential_query_failures.append(record_type)

                print(f"\n[!] {record_type} lookup failed: {e}")


            
        # Analyze DNSSEC record presence
        results["dnskey_detected"] = bool(
            results["records"].get("DNSKEY")
        )

        results["ds_detected"] = bool(
            results["records"].get("DS")
        )

        results["rrsig_detected"] = bool(
            results["records"].get("RRSIG")
        )

        # Check AD flag using a DNS response
        print("\n[*] Checking DNSSEC Validation Status")
        print("-" * 45)

        try:

            validation_answer = resolver.resolve(
            self.zone,
            "A",
            lifetime=5,
            search=False
        )

            flags = validation_answer.response.flags

            ad_flag = bool(flags & dns.flags.AD)

            results["ad_flag"] = ad_flag

            if ad_flag:
                print("[+] AD Flag: Present")
                print("[+] Resolver reports DNSSEC validation.")
            else:
                print("[-] AD Flag: Not present")
                print("[!] DNSSEC validation not confirmed.")

        except dns.exception.DNSException:

            print("[-] A record unavailable; trying AAAA.")

            try:
                validation_answer = resolver.resolve(
                    self.zone,
                    "AAAA",
                    lifetime=5,
                    search=False
                )

                ad_flag = bool(
                    validation_answer.response.flags & dns.flags.AD
                )

                results["ad_flag"] = ad_flag

                print(
                    f"[+] AD Flag: {'Present' if ad_flag else 'Not present'}"
                )

            except dns.exception.DNSException as e:

                print(f"[!] Validation check unavailable: {e}")

        # Determine configuration status
        # Determine DNSSEC status
        if essential_query_failures:

            results["status"] = "INCONCLUSIVE"

        elif results["dnskey_detected"] and results["rrsig_detected"]:

            results["status"] = "DNSSEC_RECORDS_DETECTED"

        elif results["dnskey_detected"] or results["rrsig_detected"]:

            results["status"] = "PARTIAL_DNSSEC_RECORDS"

        else:

            results["status"] = "NO_DNSSEC_RECORDS_DETECTED"
        # Final summary
        print("\n" + "=" * 60)
        print("                 DNSSEC SUMMARY")
        print("=" * 60)

        print(f"[+] DNSKEY Detected : {results['dnskey_detected']}")
        print(f"[+] DS Detected     : {results['ds_detected']}")
        print(f"[+] RRSIG Detected  : {results['rrsig_detected']}")
        print(f"[+] AD Flag         : {results['ad_flag']}")
        print(f"[+] Status          : {results['status']}")

        print("\n[+] DNSSEC Analysis Completed")
        print("=" * 60)

        return results


    def run_all(self):

        print("\n" + "=" * 60)
        print("       ENUMRECON - COMPLETE DNS ENUMERATION")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")
        print(f"[+] DNS Zone: {self.zone}")
        results = {}

        # Determine whether target is an IP or domain.
        try:
            ipaddress.ip_address(self.target)
            target_type = "IP"

        except ValueError:
            target_type = "DOMAIN"

        if target_type == "IP":

            tasks = [
                ("Reverse DNS", self.reverse_dns)
            ]

        else:

            tasks = [
                ("DNS Records", self.dns_records),
                ("Nameserver Enumeration", self.nameserver_enum),
                ("Zone Transfer", self.zone_transfer),
                ("DNSSEC Analysis", self.dnssec_analysis)
            ]

        for task_name, task_function in tasks:

            print(f"\n[*] Running: {task_name}")

            try:
                results[task_name] = task_function()
                print(f"[+] {task_name} completed.")

            except Exception as error:

                print(f"[!] {task_name} failed: {error}")

                results[task_name] = {
                    "error": str(error)
                }

        print("\n" + "=" * 60)
        print("          DNS ENUMERATION SUMMARY")
        print("=" * 60)

        for task_name, task_result in results.items():

            status = (
                "FAILED"
                if isinstance(task_result, dict) and "error" in task_result
                else "COMPLETED"
            )

            print(f"[+] {task_name}: {status}")

        print("\n[+] DNS Enumeration Finished.")
        print("=" * 60)

        return results


    

class SubdomainEnum:

    def __init__(self, target, wordlist_path=None):

        self.target = target.strip().lower().rstrip(".")

        # Handle URL input
        if "://" in self.target:
            self.target = urlparse(self.target).hostname or ""

        # Reject IP addresses
        try:
            ipaddress.ip_address(self.target)
            raise ValueError(
                "Subdomain enumeration requires a domain name."
            )
        except ValueError as e:
            if str(e) == "Subdomain enumeration requires a domain name.":
                raise

        # Validate domain format
        domain_pattern = (
            r"^(?=.{1,253}$)"
            r"(?:[a-z0-9]"
            r"(?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z]{2,63}$"
        )

        if not re.match(domain_pattern, self.target):
            raise ValueError("Invalid domain name.")

        self.subdomains = set()
        self.sources = {}

        # DNS resolver configuration
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 3
        self.resolver.lifetime = 5

        # Default wordlist location: same directory as this file
        if wordlist_path is None:
            self.wordlist_path = (
                Path(__file__).resolve().parent / "subdomains.txt"
            )
        else:
            self.wordlist_path = Path(wordlist_path)

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "EnumRecon/1.0 (authorized security assessment)"
        })

    # --------------------------------------------------
    # HELPER: Validate and store subdomains
    # --------------------------------------------------

    def _add_subdomain(self, hostname):

        hostname = hostname.strip().lower().rstrip(".")

        if hostname.startswith("*."):
            hostname = hostname[2:]

        if hostname == self.target:
            return False

        if hostname.endswith("." + self.target):
            self.subdomains.add(hostname)
            return True

        return False

    # --------------------------------------------------
    # HELPER: Resolve DNS records
    # --------------------------------------------------

    def _resolve_name(self, hostname):

        records = {
            "A": [],
            "AAAA": []
        }

        for record_type in ["A", "AAAA"]:

            try:

                answers = self.resolver.resolve(
                    hostname,
                    record_type,
                    lifetime=5,
                    search=False
                )

                records[record_type] = [
                    answer.to_text() for answer in answers
                ]

            except dns.exception.DNSException:
                continue

        return records

    # --------------------------------------------------
    # 1. SEARCH ENGINE ENUMERATION
    # --------------------------------------------------

    def search_engines(self):

        print("\n[*] Starting Search Engine Enumeration")

        discovered = set()

        try:

            url = "https://html.duckduckgo.com/html/"

            response = self.session.get(
                url,
                params={"q": f"site:{self.target}"},
                timeout=15
            )

            response.raise_for_status()

            soup = BeautifulSoup(
                response.text,
                "html.parser"
            )

            for link in soup.select("a.result__a"):

                href = link.get("href", "")

                parsed = urlparse(href)

                # Handle DuckDuckGo redirect URLs
                if "uddg" in parse_qs(parsed.query):
                    href = unquote(
                        parse_qs(parsed.query)["uddg"][0]
                    )

                hostname = urlparse(href).hostname

                if hostname and self._add_subdomain(hostname):
                    discovered.add(hostname.lower())

            print(f"[+] Search engine results: {len(discovered)}")

        except requests.RequestException as e:

            print(f"[!] Search engine request failed: {e}")

        self.sources["search_engines"] = discovered

        return discovered

    # --------------------------------------------------
    # 2. CERTIFICATE TRANSPARENCY ENUMERATION
    # --------------------------------------------------

    def crtsh_lookup(self):

        print("\n[*] Starting Certificate Transparency Lookup")

        discovered = set()

        try:

            url = "https://crt.sh/"

            response = self.session.get(
                url,
                params={"q": f"%.{self.target}", "output": "json"},
                timeout=30
            )

            response.raise_for_status()

            data = response.json()

            for entry in data:

                names = entry.get("name_value", "").splitlines()

                for name in names:

                    name = name.strip().lower()

                    if self._add_subdomain(name):
                        discovered.add(name.lstrip("*."))

            print(f"[+] CT subdomains discovered: {len(discovered)}")

        except (requests.RequestException, ValueError) as e:

            print(f"[!] Certificate lookup failed: {e}")

        self.sources["crtsh"] = discovered

        return discovered

    # --------------------------------------------------
    # 3. DNS BRUTE FORCE
    # --------------------------------------------------

    def dns_bruteforce(self):

        print("\n[*] Starting DNS Brute Force")

        discovered = set()

        if not self.wordlist_path.exists():

            print(f"[!] Wordlist not found: {self.wordlist_path}")
            print("[!] Create subdomains.txt in the modules directory.")

            self.sources["dns_bruteforce"] = discovered

            return discovered

        with self.wordlist_path.open(
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as file:

            wordlist = [
                line.strip().lower()
                for line in file
                if line.strip() and not line.startswith("#")
            ]

        print(f"[+] Wordlist entries: {len(wordlist)}")

        for word in wordlist:

            hostname = f"{word}.{self.target}"

            records = self._resolve_name(hostname)

            if records["A"] or records["AAAA"]:

                discovered.add(hostname)
                self.subdomains.add(hostname)

                print(f"[+] Found: {hostname}")

        print(f"[+] Brute force results: {len(discovered)}")

        self.sources["dns_bruteforce"] = discovered

        return discovered

    # --------------------------------------------------
    # 4. SUBDOMAIN PERMUTATIONS
    # --------------------------------------------------

    def permutations(self):

        print("\n[*] Starting Subdomain Permutations")

        discovered = set()

        prefixes = [
            "dev",
            "test",
            "staging",
            "admin",
            "beta",
            "old",
            "new",
            "backup",
            "api"
        ]

        suffixes = [
            "dev",
            "test",
            "staging",
            "v2",
            "new",
            "backup"
        ]

        base_names = set(self.subdomains)

        candidates = set()

        for subdomain in base_names:

            label = subdomain.replace(
                "." + self.target, ""
            )

            if "." in label:
                continue

            for prefix in prefixes:

                candidates.add(
                    f"{prefix}-{label}.{self.target}"
                )

            for suffix in suffixes:

                candidates.add(
                    f"{label}-{suffix}.{self.target}"
                )

        print(f"[+] Generated candidates: {len(candidates)}")

        # Limit requests to avoid excessive DNS queries
        for hostname in sorted(candidates)[:500]:

            records = self._resolve_name(hostname)

            if records["A"] or records["AAAA"]:

                discovered.add(hostname)
                self.subdomains.add(hostname)

                print(f"[+] Found: {hostname}")

        print(f"[+] New subdomains: {len(discovered)}")

        self.sources["permutations"] = discovered

        return discovered

    # --------------------------------------------------
    # 5. RESOLVE SUBDOMAINS
    # --------------------------------------------------

    def resolve_subdomains(self):

        print("\n[*] Resolving Discovered Subdomains")

        results = {}

        for hostname in sorted(self.subdomains):

            records = self._resolve_name(hostname)

            results[hostname] = records

            print(f"\n[+] {hostname}")

            if records["A"]:

                for address in records["A"]:
                    print(f"    IPv4: {address}")

            if records["AAAA"]:

                for address in records["AAAA"]:
                    print(f"    IPv6: {address}")

            if not records["A"] and not records["AAAA"]:

                print("    [-] No A/AAAA records resolved.")

        self.sources["resolved"] = results

        return results

    # --------------------------------------------------
    # 6. POTENTIAL SUBDOMAIN TAKEOVER DETECTION
    # --------------------------------------------------

    def check_takeover(self):

        print("\n[*] Checking Potential Subdomain Takeover Risks")

        results = {}

        # Known CNAME hosting patterns.
        # These are indicators only, not proof of takeover.
        providers = [
            "github.io",
            "herokuapp.com",
            "azurewebsites.net",
            "cloudapp.net",
            "s3.amazonaws.com",
            "amazonaws.com",
            "shopify.com",
            "myshopify.com",
            "cloudfront.net",
            "netlify.app",
            "vercel.app"
        ]

        for hostname in sorted(self.subdomains):

            try:

                answers = self.resolver.resolve(
                    hostname,
                    "CNAME",
                    lifetime=5,
                    search=False
                )

                cname_target = str(
                    answers[0].target
                ).rstrip(".").lower()

                provider_match = next(
                    (
                        provider for provider in providers
                        if cname_target == provider
                        or cname_target.endswith("." + provider)
                    ),
                    None
                )

                if not provider_match:
                    continue

                # Check whether the CNAME destination exists
                destination_exists = False
                destination_nxdomain = False

                for record_type in ["A", "AAAA"]:

                    try:

                        self.resolver.resolve(
                            cname_target,
                            record_type,
                            lifetime=5,
                            search=False
                        )

                        destination_exists = True
                        break

                    except dns.resolver.NXDOMAIN:

                        destination_nxdomain = True
                        continue

                    except dns.exception.DNSException:

                        continue

                if destination_nxdomain and not destination_exists:

                    status = "POTENTIAL_DANGLING_CNAME"

                else:

                    status = "PROVIDER_CNAME_FOUND"

                results[hostname] = {
                    "cname": cname_target,
                    "provider": provider_match,
                    "status": status
                }

                print(f"\n[+] Subdomain: {hostname}")
                print(f"[+] CNAME: {cname_target}")
                print(f"[+] Provider: {provider_match}")
                print(f"[+] Status: {status}")

            except dns.exception.DNSException:
                continue

        self.sources["takeover"] = results

        if not results:
            print("[-] No matching provider CNAMEs found.")

        print(f"\n[+] Potential configurations checked: {len(results)}")

        return results

    # --------------------------------------------------
    # 7. RUN ALL ENUMERATION METHODS
    # --------------------------------------------------

    def run_all(self):

        print("\n" + "=" * 60)
        print("       ENUMRECON - SUBDOMAIN ENUMERATION")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")

        results = {}

        tasks = [
            ("Search Engines", self.search_engines),
            ("Certificate Transparency", self.crtsh_lookup),
            ("DNS Brute Force", self.dns_bruteforce),
            ("Permutations", self.permutations),
            ("DNS Resolution", self.resolve_subdomains),
            ("Takeover Analysis", self.check_takeover)
        ]

        for name, function in tasks:

            print("\n" + "=" * 60)
            print(f"[*] Running: {name}")
            print("=" * 60)

            try:

                results[name] = function()

                print(f"\n[+] {name} completed.")

            except Exception as e:

                print(f"\n[!] {name} failed: {e}")

                results[name] = {
                    "error": str(e)
                }

        # Final summary
        print("\n" + "=" * 60)
        print("          SUBDOMAIN ENUMERATION SUMMARY")
        print("=" * 60)

        print(f"\n[+] Total Unique Subdomains: {len(self.subdomains)}")

        for name, function_results in self.sources.items():

            if isinstance(function_results, dict):
                count = len(function_results)
            else:
                count = len(function_results)

            print(f"[+] {name}: {count}")

        print("\n[+] Enumeration Completed.")
        print("=" * 60)

        results["all_subdomains"] = sorted(self.subdomains)

        return results



class NmapScanner:

    def __init__(self, target):

        self.target = target.strip()

        # Extract hostname if URL is supplied
        if "://" in self.target:
            self.target = urlparse(self.target).hostname or ""

        self.target = self.target.rstrip(".").lower()

        # Validate target and identify IP version
        try:
            ip = ipaddress.ip_address(self.target)
            self.ip_version = ip.version

        except ValueError:

            self.ip_version = None

            domain_pattern = (
                r"^(?=.{1,253}$)"
                r"(?:[a-zA-Z0-9]"
                r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
                r"[a-zA-Z]{2,63}$"
            )

            if not re.match(domain_pattern, self.target):
                raise ValueError("Invalid domain or IP address.")

        self.open_ports = {}
        self.services = {}
        self.scan_results = {}

    # --------------------------------------------------
    # HELPER: NMAP COMMAND
    # --------------------------------------------------

    def _command(self, arguments):

        command = ["nmap"]

        if self.ip_version == 6:
            command.append("-6")

        command.extend(arguments)
        command.extend(["-oX", "-", self.target])

        return command

    # --------------------------------------------------
    # HELPER: PARSE NMAP XML
    # --------------------------------------------------

    def _parse_xml(self, xml_output):

        results = {
            "target": self.target,
            "hosts": [],
            "error": None
        }

        try:

            root = ET.fromstring(xml_output)

            for host in root.findall("host"):

                host_data = {
                    "addresses": [],
                    "hostnames": [],
                    "status": None,
                    "ports": [],
                    "os": []
                }

                status = host.find("status")

                if status is not None:
                    host_data["status"] = status.get("state")

                for address in host.findall("address"):

                    host_data["addresses"].append({
                        "address": address.get("addr"),
                        "type": address.get("addrtype")
                    })

                hostnames = host.find("hostnames")

                if hostnames is not None:

                    for hostname in hostnames.findall("hostname"):

                        host_data["hostnames"].append(
                            hostname.get("name")
                        )

                ports = host.find("ports")

                if ports is not None:

                    for port in ports.findall("port"):

                        state = port.find("state")
                        service = port.find("service")

                        port_data = {
                            "port": int(port.get("portid")),
                            "protocol": port.get("protocol"),
                            "state": state.get("state") if state is not None else "unknown",
                            "reason": state.get("reason") if state is not None else None,
                            "service": {},
                            "scripts": []
                        }

                        if service is not None:

                            port_data["service"] = {
                                "name": service.get("name"),
                                "product": service.get("product"),
                                "version": service.get("version"),
                                "extra_info": service.get("extrainfo"),
                                "tunnel": service.get("tunnel")
                            }

                        for script in port.findall("script"):

                            port_data["scripts"].append({
                                "id": script.get("id"),
                                "output": script.get("output")
                            })

                        host_data["ports"].append(port_data)

                os_element = host.find("os")

                if os_element is not None:

                    for match in os_element.findall("osmatch"):

                        host_data["os"].append({
                            "name": match.get("name"),
                            "accuracy": match.get("accuracy")
                        })

                results["hosts"].append(host_data)

            return results

        except ET.ParseError as e:

            results["error"] = f"XML parsing error: {e}"
            return results

    # --------------------------------------------------
    # HELPER: EXECUTE NMAP
    # --------------------------------------------------

    def _run_nmap(self, scan_name, arguments, timeout=600):

        print(f"\n[*] Starting {scan_name}")
        print("-" * 55)

        if not shutil.which("nmap"):

            print("[!] Nmap is not installed or not in PATH.")

            return {
                "target": self.target,
                "error": "Nmap not found.",
                "hosts": []
            }

        command = self._command(arguments)

        print(f"[+] Target: {self.target}")
        print(f"[+] Command: {' '.join(command)}")

        try:

            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False
            )

            results = self._parse_xml(process.stdout)

            if process.returncode != 0:

                results["error"] = (
                    process.stderr.strip()
                    or f"Nmap exited with code {process.returncode}"
                )

            if results["error"]:
                print(f"[!] {results['error']}")

            self._display_results(results)

            return results

        except subprocess.TimeoutExpired:

            print("[!] Scan timed out.")

            return {
                "target": self.target,
                "error": "Scan timed out.",
                "hosts": []
            }

        except OSError as e:

            print(f"[!] Execution error: {e}")

            return {
                "target": self.target,
                "error": str(e),
                "hosts": []
            }

    # --------------------------------------------------
    # HELPER: DISPLAY RESULTS
    # --------------------------------------------------

    def _display_results(self, results):

        for host in results.get("hosts", []):

            print(f"\n[+] Host Status: {host['status']}")

            for address in host["addresses"]:
                print(
                    f"[+] Address: {address['address']} "
                    f"({address['type']})"
                )

            for hostname in host["hostnames"]:
                print(f"[+] Hostname: {hostname}")

            for port in host["ports"]:

                service = port["service"]

                print(
                    f"\n[+] {port['port']}/{port['protocol']} "
                    f"- {port['state']}"
                )

                print(
                    f"    Service: {service.get('name') or 'Unknown'}"
                )

                if service.get("product"):
                    print(f"    Product: {service['product']}")

                if service.get("version"):
                    print(f"    Version: {service['version']}")

                if service.get("extra_info"):
                    print(f"    Extra: {service['extra_info']}")

                for script in port["scripts"]:

                    print(f"    NSE: {script['id']}")
                    print(f"    Output: {script['output']}")

            for os_info in host["os"]:

                print(
                    f"[+] OS: {os_info['name']} "
                    f"({os_info['accuracy']}% accuracy)"
                )

    # --------------------------------------------------
    # 1. CHECK NMAP INSTALLATION
    # --------------------------------------------------

    def check_nmap(self):

        print("\n[*] Checking Nmap Installation")

        nmap_path = shutil.which("nmap")

        if not nmap_path:

            print("[!] Nmap is not installed.")
            return False

        try:

            result = subprocess.run(
                ["nmap", "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )

            print("[+] Nmap is installed.")
            print(result.stdout.splitlines()[0])
            print(f"[+] Location: {nmap_path}")

            return True

        except (OSError, subprocess.TimeoutExpired) as e:

            print(f"[!] Nmap check failed: {e}")
            return False

    # --------------------------------------------------
    # 2. COMMON PORT SCAN
    # --------------------------------------------------

    def common_ports(self):

        results = self._run_nmap(
            "Common Port Scan",
            [
                "-sT",
                "--top-ports", "1000",
                "-T3",
                "--reason"
            ]
        )

        self.scan_results["common_ports"] = results

        self._collect_open_ports(results)

        return results

    # --------------------------------------------------
    # 3. FULL TCP PORT SCAN
    # --------------------------------------------------

    def full_port_scan(self):

        print("\n[!] Full TCP scan may take considerable time.")

        results = self._run_nmap(
            "Full TCP Port Scan",
            [
                "-sT",
                "-p-",
                "--open",
                "-T3",
                "--reason"
            ],
            timeout=1800
        )

        self.scan_results["full_port_scan"] = results

        self._collect_open_ports(results)

        return results

    # --------------------------------------------------
    # 4. SERVICE AND VERSION DETECTION
    # --------------------------------------------------

    def service_detection(self):

        results = self._run_nmap(
            "Service and Version Detection",
            [
                "-sT",
                "-sV",
                "--version-light",
                "--top-ports", "1000",
                "-T3",
                "--reason"
            ],
            timeout=900
        )

        self.scan_results["service_detection"] = results

        for host in results.get("hosts", []):

            for port in host["ports"]:

                if port["state"] != "open":
                    continue

                key = (
                    f"{port['port']}/"
                    f"{port['protocol']}"
                )

                self.services[key] = port["service"]

        self._collect_open_ports(results)

        return results

    # --------------------------------------------------
    # 5. OPERATING SYSTEM DETECTION
    # --------------------------------------------------

    def os_detection(self):

        results = self._run_nmap(
            "Operating System Detection",
            [
                "-O",
                "--osscan-limit",
                "-T3"
            ],
            timeout=300
        )

        self.scan_results["os_detection"] = results

        return results

    # --------------------------------------------------
    # 6. SELECTED INFORMATIONAL NSE SCRIPTS
    # --------------------------------------------------

    def script_scan(self):

        scripts = (
            "banner,"
            "http-title,"
            "http-server-header,"
            "ssh-hostkey,"
            "ssl-cert,"
            "ftp-syst,"
            "smtp-commands"
        )

        results = self._run_nmap(
            "Selected NSE Enumeration",
            [
                "-sT",
                "-sV",
                "--top-ports", "1000",
                "--script", scripts,
                "-T3"
            ],
            timeout=900
        )

        self.scan_results["script_scan"] = results

        return results

    # --------------------------------------------------
    # HELPER: COLLECT OPEN PORTS
    # --------------------------------------------------

    def _collect_open_ports(self, results):

        for host in results.get("hosts", []):

            for port in host["ports"]:

                if port["state"] == "open":

                    key = (
                        f"{port['port']}/"
                        f"{port['protocol']}"
                    )

                    self.open_ports[key] = port

    # --------------------------------------------------
    # 7. PORT ANALYSIS
    # --------------------------------------------------

    def port_analysis(self):

        print("\n" + "=" * 60)
        print("                 PORT ANALYSIS")
        print("=" * 60)

        if not self.open_ports:

            print("[-] No open ports collected.")
            return {}

        categories = {
            "Web": [80, 443, 8080, 8443],
            "Remote Access": [22, 23, 3389, 5900],
            "File Transfer": [20, 21, 69, 445],
            "Mail": [25, 110, 143, 465, 587, 993, 995],
            "Database": [1433, 1521, 3306, 5432, 6379, 27017],
            "DNS": [53],
            "Other": []
        }

        analysis = {
            category: [] for category in categories
        }

        for key, data in self.open_ports.items():

            port_number = data["port"]

            assigned = False

            for category, ports in categories.items():

                if category == "Other":
                    continue

                if port_number in ports:

                    analysis[category].append(key)
                    assigned = True
                    break

            if not assigned:
                analysis["Other"].append(key)

        for category, ports in analysis.items():

            if ports:

                print(f"\n[+] {category} Ports")

                for port in ports:
                    print(f"    {port}")

        print("\n" + "=" * 60)

        return analysis

    # --------------------------------------------------
    # 8. COMPLETE SCAN WORKFLOW
    # --------------------------------------------------

    def scan_all(self, include_full_port_scan=False):

        print("\n" + "=" * 60)
        print("          ENUMRECON - NMAP SCANNER")
        print("=" * 60)

        if not self.check_nmap():

            print("[!] Cannot continue without Nmap.")
            return {}

        results = {}

        tasks = [
            ("Common Ports", self.common_ports),
            ("Service Detection", self.service_detection),
            ("OS Detection", self.os_detection),
            ("NSE Enumeration", self.script_scan)
        ]

        if include_full_port_scan:

            tasks.insert(
                1,
                ("Full Port Scan", self.full_port_scan)
            )

        for name, function in tasks:

            print(f"\n[*] Executing: {name}")

            try:

                results[name] = function()

            except Exception as e:

                print(f"[!] {name} failed: {e}")

                results[name] = {
                    "error": str(e)
                }

        results["port_analysis"] = self.port_analysis()

        results["open_ports"] = self.open_ports
        results["services"] = self.services

        print("\n" + "=" * 60)
        print("[+] Nmap Scanning Completed")
        print(f"[+] Unique Open Ports: {len(self.open_ports)}")
        print(f"[+] Identified Services: {len(self.services)}")
        print("=" * 60)

        return results

    # --------------------------------------------------
    # 9. MAIN ENTRY POINT
    # --------------------------------------------------

    def run_all(self, include_full_port_scan=False):

        return self.scan_all(
            include_full_port_scan=include_full_port_scan
        )



class WebEnum:

    def __init__(self, target, wordlist_path=None):

        self.target = target.strip()
        self.base_url = None
        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent": "EnumRecon/1.0 (Authorized Security Assessment)"
        })

        self.timeout = 8
        self.max_pages = 10

        # Automatically load wordlist from this module's directory.
        # A custom path can be provided later.
        if wordlist_path:
            self.wordlist_path = Path(wordlist_path)
        else:
            self.wordlist_path = (
                Path(__file__).resolve().parent / "web_wordlist.txt"
            )

        self.results = {}

        self.visited_urls = set()
        self.discovered_urls = set()
        self.discovered_forms = []
        self.discovered_parameters = set()
        self.javascript_files = set()

    # --------------------------------------------------
    # URL NORMALIZATION
    # --------------------------------------------------

    def _normalize_target(self):

        target = self.target.strip()

        if not re.match(r"^https?://", target, re.IGNORECASE):
            target = "https://" + target

        parsed = urlparse(target)

        if not parsed.hostname:
            raise ValueError("Invalid website target.")

        hostname = parsed.hostname

        # Reject non-HTTP URL schemes.
        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS targets are supported.")

        # Validate IP addresses if the target is an IP.
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path.rstrip("/"),
            "",
            "",
            ""
        ))

    # --------------------------------------------------
    # HTTP REQUEST HELPER
    # --------------------------------------------------

    def _request(self, url, method="GET"):

        try:

            response = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                allow_redirects=True,
                verify=True
            )

            return response

        except requests.exceptions.RequestException as error:

            print(f"[!] Request failed: {url}")
            print(f"    Reason: {error}")

            return None

    # --------------------------------------------------
    # 1. CHECK WEB ACCESS
    # --------------------------------------------------

    def check_web_access(self):

        print("\n[+] Checking website availability...")

        original_url = self._normalize_target()

        parsed = urlparse(original_url)

        # Try the supplied scheme first.
        # If it fails, try the alternative scheme.
        schemes = [parsed.scheme]

        alternative = "http" if parsed.scheme == "https" else "https"
        schemes.append(alternative)

        for scheme in schemes:

            candidate = urlunparse((
                scheme,
                parsed.netloc,
                parsed.path,
                "",
                "",
                ""
            ))

            response = self._request(candidate)

            if response is not None:

                self.base_url = (
                    f"{scheme}://{parsed.netloc}"
                )

                result = {
                    "url": candidate,
                    "final_url": response.url,
                    "status_code": response.status_code,
                    "status": "Reachable",
                    "https": response.url.startswith("https://"),
                    "server": response.headers.get("Server", "Not disclosed")
                }

                print(f"[+] Website reachable: {response.url}")
                print(f"[+] HTTP Status: {response.status_code}")

                self.results["web_access"] = result

                return result

        result = {
            "status": "Unreachable",
            "error": "Unable to connect using HTTP or HTTPS."
        }

        self.results["web_access"] = result

        return result

    # --------------------------------------------------
    # 2. HTTP HEADER ENUMERATION
    # --------------------------------------------------

    def get_http_headers(self):

        print("\n[+] Collecting HTTP headers...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        response = self._request(self.base_url)

        if response is None:
            return {}

        headers = dict(response.headers)

        result = {
            "url": response.url,
            "headers": headers,
            "server": headers.get("Server"),
            "powered_by": headers.get("X-Powered-By"),
            "content_type": headers.get("Content-Type"),
            "status_code": response.status_code
        }

        for name, value in headers.items():
            print(f"{name}: {value}")

        self.results["http_headers"] = result

        return result

    # --------------------------------------------------
    # 3. TECHNOLOGY DETECTION
    # --------------------------------------------------

    def technology_detection(self):

        print("\n[+] Detecting web technologies...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        response = self._request(self.base_url)

        if response is None:
            return {}

        technologies = set()

        headers = response.headers
        html = response.text.lower()

        # Web server
        server = headers.get("Server")

        if server:
            technologies.add(server)

        # Programming language indicators
        powered_by = headers.get("X-Powered-By")

        if powered_by:
            technologies.add(powered_by)

        # CMS detection
        cms_patterns = {
            "WordPress": ["wp-content", "wp-includes"],
            "Joomla": ["content=\"joomla", "/media/system/js/"],
            "Drupal": ["drupal.settings", "/sites/default/files/"],
            "Shopify": ["cdn.shopify.com", "shopify.theme"]
        }

        for cms, patterns in cms_patterns.items():

            if any(pattern in html for pattern in patterns):
                technologies.add(cms)

        # Framework indicators
        framework_patterns = {
            "React": ["react", "__react"],
            "Angular": ["ng-version", "angular"],
            "Vue.js": ["data-v-", "__vue"],
            "Next.js": ["_next/static"],
            "Laravel": ["laravel_session"]
        }

        for framework, patterns in framework_patterns.items():

            if any(pattern in html for pattern in patterns):
                technologies.add(framework)

        # Common JavaScript libraries
        libraries = {
            "jQuery": ["jquery"],
            "Bootstrap": ["bootstrap"],
            "Tailwind CSS": ["tailwind"]
        }

        for library, patterns in libraries.items():

            if any(pattern in html for pattern in patterns):
                technologies.add(library)

        result = {
            "url": response.url,
            "technologies": sorted(technologies)
        }

        for technology in sorted(technologies):
            print(f"[+] Detected: {technology}")

        self.results["technologies"] = result

        return result

    # --------------------------------------------------
    # 4. SECURITY HEADER ANALYSIS
    # --------------------------------------------------

    def security_headers(self):

        print("\n[+] Checking security headers...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        response = self._request(self.base_url)

        if response is None:
            return {}

        headers = response.headers

        security_headers_list = {
            "Strict-Transport-Security": "HSTS",
            "Content-Security-Policy": "CSP",
            "X-Frame-Options": "Clickjacking protection",
            "X-Content-Type-Options": "MIME sniffing protection",
            "Referrer-Policy": "Referrer protection",
            "Permissions-Policy": "Browser permissions policy"
        }

        findings = {}

        for header, description in security_headers_list.items():

            value = headers.get(header)

            findings[header] = {
                "description": description,
                "present": value is not None,
                "value": value
            }

            if value:
                print(f"[+] {header}: {value}")
            else:
                print(f"[-] Missing: {header}")

        result = {
            "url": response.url,
            "headers": findings
        }

        self.results["security_headers"] = result

        return result

    # --------------------------------------------------
    # 5. ROBOTS.TXT AND SITEMAP ENUMERATION
    # --------------------------------------------------

    def robots_sitemap(self):

        print("\n[+] Checking robots.txt and sitemap.xml...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        paths = [
            "/robots.txt",
            "/sitemap.xml"
        ]

        findings = {}

        for path in paths:

            url = urljoin(self.base_url + "/", path.lstrip("/"))

            response = self._request(url)

            if response is None:
                findings[path] = {
                    "found": False
                }
                continue

            if response.status_code != 200:

                findings[path] = {
                    "found": False,
                    "status_code": response.status_code
                }

                continue

            findings[path] = {
                "found": True,
                "status_code": response.status_code,
                "content": response.text[:10000]
            }

            print(f"[+] Found: {url}")

            if path == "/robots.txt":

                for line in response.text.splitlines():

                    line = line.strip()

                    if line.lower().startswith(
                        ("disallow:", "allow:", "sitemap:")
                    ):
                        print(f"    {line}")

            elif path == "/sitemap.xml":

                try:

                    root = ET.fromstring(response.content)

                    sitemap_urls = []

                    for element in root.iter():

                        if element.tag.endswith("loc") and element.text:
                            sitemap_urls.append(element.text.strip())

                    findings[path]["urls"] = sitemap_urls

                    for sitemap_url in sitemap_urls:
                        self.discovered_urls.add(sitemap_url)

                except ET.ParseError:

                    findings[path]["parse_error"] = True

        self.results["robots_sitemap"] = findings

        return findings

    # --------------------------------------------------
    # 6. LINK, FORM AND PARAMETER COLLECTION
    # --------------------------------------------------

    def crawl_links(self):

        print("\n[+] Crawling website links...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        base_hostname = urlparse(self.base_url).hostname

        queue = [self.base_url]

        self.visited_urls.clear()
        self.discovered_urls.clear()
        self.discovered_forms.clear()
        self.discovered_parameters.clear()
        self.javascript_files.clear()

        while queue and len(self.visited_urls) < self.max_pages:

            current_url = queue.pop(0)

            if current_url in self.visited_urls:
                continue

            self.visited_urls.add(current_url)

            response = self._request(current_url)

            if response is None:
                continue

            if response.status_code >= 400:
                continue

            final_url = response.url

            # Do not crawl external websites.
            if urlparse(final_url).hostname != base_hostname:
                continue

            soup = BeautifulSoup(response.text, "html.parser")

            # Extract links
            for tag in soup.find_all("a", href=True):

                link = urljoin(final_url, tag["href"])

                parsed = urlparse(link)

                if parsed.hostname != base_hostname:
                    continue

                clean_url = urlunparse((
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    parsed.query,
                    ""
                ))

                self.discovered_urls.add(clean_url)

                # Extract query parameters
                parameters = parse_qs(parsed.query)

                for parameter in parameters:
                    self.discovered_parameters.add(parameter)

                if clean_url not in self.visited_urls:
                    if clean_url not in queue:
                        queue.append(clean_url)

            # Extract forms
            for form in soup.find_all("form"):

                action = urljoin(
                    final_url,
                    form.get("action", "")
                )

                form_data = {
                    "page": final_url,
                    "action": action,
                    "method": form.get("method", "GET").upper(),
                    "inputs": []
                }

                for field in form.find_all(["input", "textarea", "select"]):

                    name = field.get("name")

                    if name:
                        form_data["inputs"].append({
                            "name": name,
                            "type": field.get("type", field.name)
                        })

                self.discovered_forms.append(form_data)

            # Extract JavaScript files
            for script in soup.find_all("script", src=True):

                js_url = urljoin(final_url, script["src"])

                if urlparse(js_url).hostname == base_hostname:
                    self.javascript_files.add(js_url)

            time.sleep(0.2)

        result = {
            "visited_pages": sorted(self.visited_urls),
            "discovered_urls": sorted(self.discovered_urls),
            "forms": self.discovered_forms,
            "parameters": sorted(self.discovered_parameters),
            "javascript_files": sorted(self.javascript_files)
        }

        print(f"[+] Pages visited: {len(self.visited_urls)}")
        print(f"[+] URLs discovered: {len(self.discovered_urls)}")
        print(f"[+] Forms discovered: {len(self.discovered_forms)}")
        print(f"[+] Parameters discovered: {len(self.discovered_parameters)}")
        print(f"[+] JavaScript files: {len(self.javascript_files)}")

        self.results["crawl"] = result

        return result

    # --------------------------------------------------
    # 7. DIRECTORY AND FILE ENUMERATION
    # --------------------------------------------------

    def directory_enum(self):

        print("\n[+] Starting directory enumeration...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        if not self.wordlist_path.exists():

            print("[!] Wordlist file not found.")
            print(f"[!] Expected: {self.wordlist_path}")

            return {
                "error": "Wordlist file not found.",
                "wordlist": str(self.wordlist_path)
            }

        findings = []

        with open(
            self.wordlist_path,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as wordlist:

            for line in wordlist:

                path = line.strip()

                if not path or path.startswith("#"):
                    continue

                path = path.lstrip("/")

                url = urljoin(self.base_url + "/", path)

                response = self._request(url)

                if response is None:
                    continue

                if response.status_code in (200, 204, 301, 302, 307, 308, 401, 403):
                    
                    finding = {
                        "path": "/" + path,
                        "url": response.url,
                        "status_code": response.status_code,
                        "content_length": len(response.content),
                        "content_type": response.headers.get("Content-Type")
                    }

                    findings.append(finding)

                    print(
                        f"[+] {response.status_code} "
                        f"{finding['path']}"
                    )

                time.sleep(0.2)

        result = {
            "wordlist": str(self.wordlist_path),
            "total_found": len(findings),
            "findings": findings
        }

        self.results["directory_enum"] = result

        return result

    # --------------------------------------------------
    # 8. SSL/TLS CERTIFICATE ANALYSIS
    # --------------------------------------------------

    def ssl_analysis(self):

        print("\n[+] Performing SSL/TLS certificate analysis...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        parsed = urlparse(self.base_url)

        if parsed.scheme != "https":

            result = {
                "status": "HTTPS not available"
            }

            self.results["ssl_analysis"] = result

            return result

        hostname = parsed.hostname
        port = parsed.port or 443

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (hostname, port),
                timeout=self.timeout
            ) as connection:

                with context.wrap_socket(
                    connection,
                    server_hostname=hostname
                ) as tls_connection:

                    certificate = tls_connection.getpeercert()

                    issuer = dict(
                        item[0] for item in certificate.get("issuer", ())
                    )

                    subject = dict(
                        item[0] for item in certificate.get("subject", ())
                    )

                    result = {
                        "hostname": hostname,
                        "port": port,
                        "tls_version": tls_connection.version(),
                        "cipher": tls_connection.cipher(),
                        "subject": subject,
                        "issuer": issuer,
                        "valid_from": certificate.get("notBefore"),
                        "valid_until": certificate.get("notAfter"),
                        "subject_alt_names": certificate.get(
                            "subjectAltName", ()
                        )
                    }

                    print(f"[+] TLS Version: {result['tls_version']}")
                    print(f"[+] Issuer: {issuer}")
                    print(f"[+] Valid Until: {result['valid_until']}")

                    self.results["ssl_analysis"] = result

                    return result

        except (OSError, ssl.SSLError, ValueError) as error:

            result = {
                "error": str(error)
            }

            self.results["ssl_analysis"] = result

            return result

    # --------------------------------------------------
    # 9. BASIC WEB MISCONFIGURATION CHECKS
    # --------------------------------------------------

    def misconfiguration_check(self):

        print("\n[+] Checking common web exposures...")

        if not self.base_url:
            self.check_web_access()

        if not self.base_url:
            return {}

        test_paths = [
            ".env",
            ".git/config",
            ".DS_Store",
            "phpinfo.php",
            "server-status",
            "backup.zip",
            "robots.txt",
            "sitemap.xml"
        ]

        findings = []

        for path in test_paths:

            url = urljoin(self.base_url + "/", path)

            response = self._request(url)

            if response is None:
                continue

            if response.status_code != 200:
                continue

            body = response.text[:5000].lower()

            indicators = []

            if path == ".env":

                if any(
                    value in body
                    for value in ["db_password", "app_key=", "secret_key"]
                ):
                    indicators.append("Possible environment configuration exposure")

            elif path == ".git/config":

                if "[core]" in body or "[remote" in body:
                    indicators.append("Git configuration content detected")

            elif path == ".ds_store":

                indicators.append("Potential macOS metadata file exposure")

            elif path == "phpinfo.php":

                if "php version" in body or "phpinfo()" in body:
                    indicators.append("PHP information page detected")

            elif path == "server-status":

                if "apache server status" in body:
                    indicators.append("Apache server status page detected")

            elif path in ("robots.txt", "sitemap.xml"):

                indicators.append("Publicly accessible discovery file")

            elif path == "backup.zip":

                indicators.append("Backup file returned HTTP 200; verify its contents")

            if indicators:

                finding = {
                    "path": "/" + path,
                    "status_code": response.status_code,
                    "indicators": indicators
                }

                findings.append(finding)

                print(f"[!] Potential exposure: /{path}")

        result = {
            "findings": findings,
            "total_findings": len(findings)
        }

        self.results["misconfiguration_checks"] = result

        return result

    # --------------------------------------------------
    # 10. RUN ALL ENUMERATION TASKS
    # --------------------------------------------------

    def run_all(self, include_directory_enum=False):

        print("\n" + "=" * 60)
        print("          ENUMRECON - WEB ENUMERATION")
        print("=" * 60)

        tasks = [
            ("Web Access", self.check_web_access),
            ("HTTP Headers", self.get_http_headers),
            ("Technology Detection", self.technology_detection),
            ("Security Headers", self.security_headers),
            ("Robots and Sitemap", self.robots_sitemap),
            ("Link and Form Crawling", self.crawl_links),
            ("SSL/TLS Analysis", self.ssl_analysis),
            ("Misconfiguration Checks", self.misconfiguration_check)
        ]

        if include_directory_enum:
            tasks.append(
                ("Directory Enumeration", self.directory_enum)
            )

        for task_name, task_function in tasks:

            try:

                task_function()

            except Exception as error:

                print(f"[!] {task_name} failed: {error}")

                self.results[task_name] = {
                    "error": str(error)
                }
        # Web Enumeration Summary
        print("\n" + "=" * 60)
        print("          WEB ENUMERATION SUMMARY")
        print("=" * 60)

        for task_name, task_results in self.results.items():

            if isinstance(task_results, dict) and "error" in task_results:
                print(f"[!] {task_name}: FAILED")
            else:
                print(f"[+] {task_name}: COMPLETED")


        print(f"\n[+] Total Tasks: {len(tasks)}")

        completed = sum(
    1 for result in self.results.values()
            if isinstance(result, dict) and "error" not in result
        )

        failed = sum(
            1 for result in self.results.values()
            if isinstance(result, dict) and "error" in result
        )

        print(f"[+] Completed: {completed}")
        print(f"[+] Failed: {failed}")
        print(f"[+] Failed: {sum(1 for result in self.results.values() if isinstance(result, dict) and 'error' in result)}")
        print("\n" + "=" * 60)
        print("          WEB ENUMERATION COMPLETED")
        print("=" * 60)

        return self.results


def validate_target(target):

    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target cannot be empty.")

    original = target.strip()
    value = original

    # Handle IP addresses entered without a URL scheme
    try:
        ip = ipaddress.ip_address(value)

        return {
            "valid": True,
            "original": original,
            "target": str(ip),
            "type": f"IPv{ip.version}",
            "ip_version": ip.version,
            "scheme": None,
            "port": None
        }

    except ValueError:
        pass

    # Parse URLs and domain names
    if "://" not in value:
        value = "//" + value

    try:
        parsed = urlsplit(value)

        if not parsed.hostname:
            raise ValueError("Invalid target.")

        # Reject credentials and unsupported URL components
        if parsed.username or parsed.password:
            raise ValueError("Credentials are not allowed in the target.")

        hostname = parsed.hostname.rstrip(".").lower()

        # Check whether hostname is an IP address
        try:
            ip = ipaddress.ip_address(hostname)

            return {
                "valid": True,
                "original": original,
                "target": str(ip),
                "type": f"IPv{ip.version}",             
                "ip_version": ip.version,
                "scheme": parsed.scheme or None,
                "port": parsed.port
            }

        except ValueError:
            pass

        # Convert internationalized domain names
        hostname = hostname.encode("idna").decode("ascii")

        # Validate domain format
        if len(hostname) > 253:
            raise ValueError("Domain name is too long.")

        labels = hostname.split(".")

        if len(labels) < 2:
            raise ValueError("Enter a valid domain name.")

        for label in labels:
            if (
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label
                )
            ):
                raise ValueError("Invalid domain name.")

        port = parsed.port

        if parsed.scheme and parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")

        return {
            "valid": True,
            "original": original,
            "target": hostname,
            "type": "DOMAIN",
            "ip_version": None,
            "scheme": parsed.scheme or None,
            "port": port
        }

    except ValueError as error:
        raise ValueError(f"Invalid target: {error}")



def banner():

    print("=" * 55)
    print(r"""
  ______                       _____                     
 |  ____|                     |  __ \                    
 | |__   _ __  _   _ _ __ ___ | |__) |___  ___ ___  _ __  
 |  __| | '_ \| | | | '_ ` _ \|  _  // _ \/ __/ _ \| '_ \ 
 | |____| | | | |_| | | | | | | | \ \  __/ (_| (_) | | | |
 |______|_| |_|\__,_|_| |_| |_|_|  \_\___|\___\___/|_| |_|
  
    """)
    print("          ENUMRECON - Reconnaissance Framework")
    print("=" * 55)

import shutil
import subprocess
from pathlib import Path


def main(subdomain_wordlist, web_wordlist, directory_enum):

    banner()

    print("\n[+] Target Configuration")

    target = input("\nEnter Website URL or IP Address: ").strip()
    try:
        
        result = validate_target(target)

    except ValueError as error:

        print(f"\n[!] Error: {error}")
        return

    print("\n[+] Target successfully configured!")
    print("-" * 45)

    print(f"Target Type : {result['type']}")
    print(f"Original    : {result['original']}")
    print(f"Target      : {result['target']}")

    if result["type"] == "DOMAIN":
        print(f"Protocol    : {result['scheme']}")
        print(f"Port        : {result['port'] or 'Default'}")

    elif result["type"] == "IPv4":
        print("IP Version  : IPv4")

    elif result["type"] == "IPv6":
        print("IP Version  : IPv6")

    print("-" * 45)

    # Store all module results
    all_results = {}

    # --------------------------------------------------
    # 1. DNS ENUMERATION
    # --------------------------------------------------

    print("\n\n[+] Starting DNS Enumeration")

    try:

        dns_enum = DNSEnum(result["target"])
        all_results["DNS"] = dns_enum.run_all()

    except Exception as error:

        print(f"[!] DNS Enumeration failed: {error}")
        all_results["DNS"] = {"error": str(error)}

    # --------------------------------------------------
    # 2. SUBDOMAIN ENUMERATION
    # --------------------------------------------------

    if result["type"] == "DOMAIN":

        print("\n\n[+] Starting Subdomain Enumeration")

        try:


            subdomain_enum = SubdomainEnum(result["target"],wordlist_path=subdomain_wordlist)
            all_results["Subdomains"] = subdomain_enum.run_all()

        except Exception as error:

            print(f"[!] Subdomain Enumeration failed: {error}")
            all_results["Subdomains"] = {"error": str(error)}

    else:

        print("\n[!] Subdomain enumeration skipped.")
        print("[!] A domain name is required.")

    # --------------------------------------------------
    # 3. PORT SCANNING AND SERVICE ENUMERATION
    # --------------------------------------------------

    print("\n\n[+] Starting Nmap Scanning")

    try:

        nmap_scanner = NmapScanner(result["target"])

        all_results["Nmap"] = nmap_scanner.run_all(
            include_full_port_scan=False
        )

    except Exception as error:

        print(f"[!] Nmap Scanning failed: {error}")
        all_results["Nmap"] = {"error": str(error)}

    # --------------------------------------------------
    # 4. WEB ENUMERATION
    # --------------------------------------------------

    print("\n\n[+] Starting Web Enumeration")

    try:

        # Original input preserves the supplied HTTP/HTTPS URL.
        web_enum = WebEnum(
    result["original"],
    wordlist_path=web_wordlist
)


        all_results["Web"] = web_enum.run_all(
    include_directory_enum=directory_enum
)

    except Exception as error:

        print(f"[!] Web Enumeration failed: {error}")
        all_results["Web"] = {"error": str(error)}

    # --------------------------------------------------
    # FINAL SUMMARY
    # --------------------------------------------------

    print("\n\n" + "=" * 60)
    print("          ENUMRECON - SCAN SUMMARY")
    print("=" * 60)

    for module_name, module_results in all_results.items():

        if isinstance(module_results, dict) and "error" in module_results:
            status = "FAILED"
        else:
            status = "EXECUTED"

        print(f"[+] {module_name}: {status}")

    print("\n[+] Reconnaissance workflow completed.")
    print("=" * 60)

    # --------------------------------------------------
    # 5. GENERATE PDF REPORT
    # --------------------------------------------------

    print("\n[+] Generating PDF Report...")
    try:
        from report_generator import generate_pdf_report

        report_path = generate_pdf_report(
            all_results,
            result["original"]
        )

        print(f"[+] PDF Report Saved: {report_path}")

    except Exception as error:
        print(f"[!] PDF generation failed: {error}")
    
    
    return all_results


if __name__ == "__main__":

    args = parse_arguments()

    subdomain_wordlist = resolve_wordlist_path(
        args.subdomain,
        "subdomains.txt"
    )

    web_wordlist = resolve_wordlist_path(
        args.web_wordlist,
        "web_wordlist.txt"
    )

    if environment_check(
    subdomain_wordlist,
    web_wordlist,
    args.directory_enum):
    
        main(
            subdomain_wordlist,
            web_wordlist,
            args.directory_enum
        )

    else:
        raise SystemExit(1)
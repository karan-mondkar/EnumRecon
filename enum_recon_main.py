
from utils.validator import validate_target
import dns.resolver
import dns.reversename
import re
import ipaddress
import requests
import dns.resolver
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote
from bs4 import BeautifulSoup


class DNSEnum:

    def __init__(self, target):

        self.target = target
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 3
        self.resolver.lifetime = 5


    def dns_records(self): 

        print("\n" + "=" * 60)
        print("           DNS RECORD ENUMERATION")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")

        # DNS record types to enumerate
        record_types = [
            "A",
            "AAAA",
            "MX",
            "NS",
            "TXT",
            "CNAME",
            "SOA",
            "CAA",
            "SRV"
        ]

        results = {}

        for record_type in record_types:

            print(f"\n[*] Checking {record_type} Records")
            print("-" * 40)

            try:

                answers = self.resolver.resolve(
                    self.target,
                    record_type,
                    lifetime=5,
                    search=False
                )

                records = []

                for answer in answers:

                    record = answer.to_text()
                    records.append(record)

                    print(f"[+] {record}")

                results[record_type] = records

            except dns.resolver.NoAnswer:

                print("[-] No records found.")
                results[record_type] = []

            except dns.resolver.NXDOMAIN:

                print("[!] Domain does not exist.")
                results[record_type] = []

                break

            except dns.resolver.NoNameservers:

                print("[!] No nameservers available.")
                results[record_type] = []

            except dns.resolver.LifetimeTimeout:

                print("[!] DNS query timed out.")
                results[record_type] = []

            except dns.exception.DNSException as e:

                print(f"[!] DNS Error: {e}")
                results[record_type] = []

        print("\n" + "=" * 60)
        print("[+] DNS Enumeration Completed")
        print("=" * 60)

        return results


    def nameserver_enum(self):

        print("\n" + "=" * 60)
        print("             NAMESERVER ENUMERATION")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")

        nameservers = []

        try:

            # Retrieve NS records
            answers = self.resolver.resolve(
                self.target,
                "NS",
                lifetime=5,
                search=False
            )

            for answer in answers:
                nameserver = str(answer.target).rstrip(".")
                nameservers.append(nameserver)

        except dns.resolver.NXDOMAIN:
            print("\n[!] Domain does not exist.")
            return {}

        except dns.resolver.NoAnswer:
            print("\n[!] No NS records found.")
            return {}

        except dns.exception.DNSException as e:
            print(f"\n[!] DNS Error: {e}")
            return {}

        results = {}

        print(f"\n[+] Nameservers Found: {len(nameservers)}")

        for ns in nameservers:

            print("\n" + "-" * 45)
            print(f"[+] Nameserver: {ns}")

            ns_data = {
                "IPv4": [],
                "IPv6": [],
                "authoritative": None
            }

            # Resolve IPv4 and IPv6 addresses
            for record_type in ["A", "AAAA"]:

                try:

                    answers = self.resolver.resolve(
                        ns,
                        record_type,
                        lifetime=5,
                        search=False
                    )

                    for answer in answers:

                        address = answer.to_text()
                        ns_data[record_type == "A" and "IPv4" or "IPv6"].append(address)

                        print(f"[+] {record_type}: {address}")

                except dns.resolver.NoAnswer:
                    print(f"[-] No {record_type} records found.")

                except dns.resolver.NXDOMAIN:
                    print(f"[!] Nameserver hostname does not exist.")

                except dns.exception.DNSException as e:
                    print(f"[!] {record_type} lookup failed: {e}")

            # Check authoritative response
            try:

                response = self.resolver.resolve(
                    self.target,
                    "SOA",
                    lifetime=5,
                    search=False
                )

                ns_data["authoritative"] = response.response.flags & dns.flags.AA != 0

                print(
                    "[+] Authoritative response: "
                    f"{'Yes' if ns_data['authoritative'] else 'No'}"
                )

            except dns.exception.DNSException as e:

                print(f"[!] SOA lookup failed: {e}")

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
            "nameservers": {},
            "vulnerable": False
        }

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
                self.target,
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
                    zone=self.target,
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

                results["vulnerable"] = True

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

        if results["vulnerable"]:

            print("[!] AXFR ACCEPTED BY AT LEAST ONE NAMESERVER")
            print("[!] Review whether this transfer was authorized.")

        else:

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

        for record_type in record_types:

            try:

                answers = resolver.resolve(
                    self.target,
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
                self.target,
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

        except dns.resolver.NoAnswer:

            print("[-] A record unavailable; trying AAAA.")

            try:

                validation_answer = resolver.resolve(
                    self.target,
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

        except dns.exception.DNSException as e:

            print(f"[!] Validation check failed: {e}")

        # Determine configuration status
        if (
            results["dnskey_detected"]
            and results["rrsig_detected"]
            and results["ds_detected"]
        ):

            results["status"] = "DNSSEC_RECORDS_DETECTED"

        elif (
            results["dnskey_detected"]
            or results["rrsig_detected"]
            or results["ds_detected"]
        ):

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
        print("          ENUMRECON - COMPLETE DNS ENUMERATION")
        print("=" * 60)

        print(f"\n[+] Target: {self.target}")
        print("[+] Starting all DNS enumeration tasks...\n")

        results = {}

        tasks = [
            ("DNS Records", self.dns_records),
            ("Nameserver Enumeration", self.nameserver_enum),
            ("Reverse DNS", self.reverse_dns),
            ("Zone Transfer", self.zone_transfer),
            ("DNSSEC Analysis", self.dnssec_analysis)
        ]

        for task_name, task_function in tasks:

            print(f"\n[*] Running: {task_name}")

            try:

                task_result = task_function()

                results[task_name] = task_result

                print(f"[+] {task_name} completed.")

            except Exception as e:

                print(f"[!] {task_name} failed: {e}")

                results[task_name] = {
                    "error": str(e)
                }

        print("\n" + "=" * 60)
        print("          DNS ENUMERATION SUMMARY")
        print("=" * 60)

        for task_name, task_result in results.items():

            if isinstance(task_result, dict) and "error" in task_result:
                status = "FAILED"
            else:
                status = "COMPLETED"

            print(f"[+] {task_name}: {status}")

        print("\n[+] Complete DNS Enumeration Finished.")
        print("=" * 60)

        return results

    pass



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


def main():

    banner()

    print("\n[+] Target Configuration")

    target = input("\nEnter Website URL or IP Address: ").strip()

    result, error = validate_target(target)

    if error:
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

    print("\n[*] Ready for reconnaissance modules.")


if __name__ == "__main__":
    main()

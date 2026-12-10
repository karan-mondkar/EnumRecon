# DNSEnum – DNS Enumeration Module
<div align="center">
  <img src="EnumRecon%20profile%20picture.png" alt="EnumRecon Logo" width="250">
</div>

## 1. Overview

`DNSEnum` is one of the core reconnaissance modules of the EnumRecon framework. It performs DNS information gathering and analysis against a specified domain or IP address.

The module uses the `dnspython` library to communicate with DNS servers, retrieve DNS records, identify nameservers, perform reverse DNS lookups, test DNS zone transfers, and examine DNSSEC-related information.

The collected results are returned as structured Python dictionaries so they can be processed by the main EnumRecon program and included in the final PDF report.

## 2. Module Features

The DNSEnum module provides the following functionality:

| Feature | Description |
|---|---|
| DNS Record Enumeration | Retrieves A, AAAA, CNAME, TXT, MX, NS, SOA, and CAA records. |
| Nameserver Enumeration | Identifies authoritative nameservers and resolves their IPv4 and IPv6 addresses. |
| Reverse DNS Lookup | Identifies PTR records associated with an IPv4 or IPv6 address. |
| DNS Zone Transfer | Tests whether a DNS server permits an AXFR zone transfer. |
| DNSSEC Analysis | Checks DNSSEC-related records and examines the DNS AD flag. |
| Error Handling | Handles DNS resolution errors, timeouts, and unavailable records. |
| Structured Results | Returns collected information in Python dictionaries. |

## 3. Required Libraries

The module uses the following Python libraries:

| Library | Purpose |
|---|---|
| `dnspython` | DNS queries, record retrieval, reverse DNS, zone transfers, and DNSSEC-related queries. |
| `ipaddress` | Identifies and validates IPv4 and IPv6 addresses. |

Install the required DNS library:

```bash
pip install dnspython
```

The `ipaddress` module is included in the Python standard library.

## 4. Class Initialization


### `DNSEnum(target)`

The constructor initializes the DNS enumeration module.

**Parameter:**

- `target`: A domain name or an IPv4/IPv6 address.

**Operations performed:**

1. Converts the target to lowercase.
2. Removes unnecessary whitespace and trailing dots.
3. Creates a DNS resolver using `dns.resolver.Resolver()`.
4. Configures the DNS resolver timeout to 3 seconds.
5. Sets the resolver lifetime to 5 seconds.
6. Initializes the DNS zone variable.
7. Checks whether the target is an IP address.
8. If the target is a domain, attempts to discover its DNS zone using `dns.resolver.zone_for_name()`.

If the target is an IP address, zone discovery is skipped because IP targets are handled through reverse DNS lookup.

**Example:**

```python
dns_enum = DNSEnum("example.com")
```

## 5. DNS Enumeration Methods

### 5.1 `dns_records()`

This method retrieves DNS records associated with the target and its discovered DNS zone.

**Supported DNS records:**

| Record | Purpose |
|---|---|
| A | Maps a hostname to an IPv4 address. |
| AAAA | Maps a hostname to an IPv6 address. |
| CNAME | Identifies a canonical name or alias. |
| TXT | Retrieves text-based DNS information. |
| MX | Identifies mail exchange servers. |
| NS | Identifies DNS nameservers. |
| SOA | Retrieves Start of Authority information. |
| CAA | Identifies certificate authorities permitted to issue certificates for a domain. |

**Working process:**

1. Displays the target hostname and discovered DNS zone.
2. Creates a dictionary containing the DNS record types to query.
3. Queries A, AAAA, CNAME, and TXT records against the target.
4. If a DNS zone is available, also queries zone-level TXT, MX, NS, SOA, and CAA records.
5. Uses the configured DNS resolver to retrieve the records.
6. Converts each DNS answer into text.
7. Stores the records in a dictionary.
8. Handles missing records, nonexistent domains, unavailable nameservers, and DNS timeouts.

**Return value:**

A dictionary containing the retrieved DNS records.

Example structure:

```python
{
    "A": ["192.0.2.10"],
    "AAAA": ["2001:db8::10"],
    "CNAME": [],
    "TXT": ["example-verification=value"],
    "TXT_ZONE": [],
    "MX": ["10 mail.example.com."],
    "NS": ["ns1.example.com."],
    "SOA": ["ns1.example.com. admin.example.com. ..."],
    "CAA": ["0 issue \"example-ca.com\""]
}
```

The values above are illustrative, not actual scan results.

### 5.2 `nameserver_enum()`

This method identifies the nameservers associated with the discovered DNS zone.

**Working process:**

1. Checks whether a DNS zone is available.
2. Retrieves NS records for the zone.
3. Extracts the nameserver hostnames.
4. Resolves each nameserver's A record.
5. Resolves each nameserver's AAAA record.
6. Sends a direct SOA DNS query to the resolved nameserver IP addresses.
7. Checks the Authoritative Answer (AA) flag in each DNS response.
8. Stores the collected information in a structured dictionary.

**Information collected:**

- Nameserver hostname
- IPv4 addresses
- IPv6 addresses
- Authoritative response status

**Return value:**

```python
{
    "ns1.example.com": {
        "IPv4": ["192.0.2.20"],
        "IPv6": ["2001:db8::20"],
        "authoritative": True
    }
}
```

The example illustrates the returned structure.

**Important:** The authoritative status is determined from the AA flag in the direct DNS response. If the check cannot be completed, the value remains `None`.

### 5.3 `reverse_dns()`

Reverse DNS lookup identifies the hostname associated with an IP address through PTR records.

This method supports both IPv4 and IPv6 addresses.

**Working process:**

1. Validates the supplied target using `ipaddress.ip_address()`.
2. Identifies the IP version.
3. Converts the IP address into its reverse DNS query name using `dns.reversename.from_address()`.
4. Sends a PTR query to the DNS resolver.
5. Extracts the returned hostnames.
6. Stores the PTR records in the result dictionary.

**Return value:**

```python
{
    "target": "192.0.2.10",
    "IP Version": "IPv4",
    "PTR Records": [
        "host.example.com"
    ]
}
```

The example is illustrative.

**Important:** Reverse DNS lookup is meaningful for IP targets. If a domain name is supplied, the method reports that a valid IPv4 or IPv6 address is required.

### 5.4 `zone_transfer()`

This method tests whether the discovered DNS zone permits a DNS zone transfer using AXFR.

A successful zone transfer may expose DNS information for the entire zone, depending on the records published in it.

**Working process:**

1. Checks whether a DNS zone was discovered.
2. Rejects IP targets because AXFR requires a domain zone.
3. Retrieves the zone's nameservers.
4. Iterates through the discovered nameservers.
5. Attempts an AXFR request using `dns.query.xfr()`.
6. Processes the returned zone using `dns.zone.from_xfr()`.
7. Extracts available DNS records.
8. Stores the transfer status and retrieved records.
9. Handles unsuccessful transfers and timeouts.

**Return value:**

```python
{
    "target": "example.com",
    "zone": "example.com",
    "nameservers": {
        "ns1.example.com": {
            "status": "SUCCESS",
            "records": [
                "www 3600 A 192.0.2.10"
            ]
        }
    },
    "axfr_accepted": True,
    "status": "SUCCESS"
}
```

The example is illustrative.

**Possible statuses:**

| Status | Meaning |
|---|---|
| `SUCCESS` | At least one nameserver accepted the AXFR request and returned zone data. |
| `NOT_ACCEPTED` | No successful zone transfer was detected. |
| `TIMEOUT` | The nameserver did not respond within the configured timeout. |
| `FAILED` | The transfer attempt failed. |
| `INCONCLUSIVE` | The module could not perform a meaningful test. |

**Security relevance:**

An unrestricted DNS zone transfer can expose internal hostnames, DNS records, and infrastructure information. Zone transfers should only be tested against systems for which permission has been granted.

### 5.5 `dnssec_analysis()`

This method examines DNSSEC-related records and checks whether the DNS resolver reports DNSSEC validation through the AD flag.

DNSSEC helps protect DNS responses against certain forms of DNS data manipulation by providing cryptographic authentication.

**DNSSEC record types checked:**

| Record | Purpose |
|---|---|
| DNSKEY | Contains public keys used for DNSSEC verification. |
| DS | Delegation Signer record linking a child zone to its parent. |
| RRSIG | Contains digital signatures associated with DNS record sets. |
| NSEC | Provides authenticated information about records that do not exist. |
| NSEC3 | Provides hashed authenticated denial-of-existence information. |
| CDS | Contains information used to update DS records in the parent zone. |
| CDNSKEY | Contains child-zone DNS key information used in key management. |

**Working process:**

1. Checks whether the target is a domain.
2. Verifies that a DNS zone is available.
3. Creates a dedicated DNS resolver.
4. Configures the resolver with EDNS and the DNSSEC DO flag.
5. Queries the DNSSEC-related record types.
6. Stores the retrieved records.
7. Checks whether DNSKEY, DS, and RRSIG records are present.
8. Performs an A record query to examine the DNS response's AD flag.
9. If the A query fails, attempts an AAAA query.
10. Determines a DNSSEC-related status based on the retrieved records and essential query failures.

**Return value:**

```python
{
    "target": "example.com",
    "records": {
        "DNSKEY": [],
        "DS": [],
        "RRSIG": [],
        "NSEC": [],
        "NSEC3": [],
        "CDS": [],
        "CDNSKEY": []
    },
    "dnskey_detected": False,
    "ds_detected": False,
    "rrsig_detected": False,
    "ad_flag": False,
    "status": "NO_DNSSEC_RECORDS_DETECTED"
}
```

The example is illustrative and does not represent an actual DNSSEC assessment.

**Possible statuses:**

| Status | Meaning |
|---|---|
| `DNSSEC_RECORDS_DETECTED` | DNSKEY and RRSIG records were detected. |
| `PARTIAL_DNSSEC_RECORDS` | Only one of the DNSKEY or RRSIG records was detected. |
| `NO_DNSSEC_RECORDS_DETECTED` | Neither DNSKEY nor RRSIG records were detected. |
| `INCONCLUSIVE` | Essential DNSSEC queries failed or the zone was unavailable. |
| `DOMAIN_NOT_FOUND` | The queried domain does not exist. |

**Important limitation:** This method checks DNSSEC-related record presence and the AD flag reported by the configured resolver. It does not independently validate the complete DNSSEC cryptographic chain of trust. An absent AD flag also does not, by itself, prove that DNSSEC is disabled.

## 6. Main Execution Method

### `run_all()`

This method coordinates the DNS enumeration operations and executes the appropriate methods based on the target type.

It is the main entry point used by the EnumRecon framework to run the DNSEnum module.

**Working process:**

1. Displays the target and discovered DNS zone.
2. Determines whether the target is an IP address or a domain.
3. Selects the appropriate enumeration tasks.
4. Executes each task individually.
5. Handles exceptions so that one failed task does not automatically stop the remaining tasks.
6. Stores each task's output in a results dictionary.
7. Displays a final execution summary.
8. Returns the collected results.

**Execution logic:**

| Target Type | Methods Executed |
|---|---|
| Domain | `dns_records()` |
| Domain | `nameserver_enum()` |
| Domain | `zone_transfer()` |
| Domain | `dnssec_analysis()` |
| IPv4 / IPv6 | `reverse_dns()` |

**Return value:**

A dictionary containing the results of all executed tasks.

Example for a domain:

```python
{
    "DNS Records": {},
    "Nameserver Enumeration": {},
    "Zone Transfer": {},
    "DNSSEC Analysis": {}
}
```

Example for an IP address:

```python
{
    "Reverse DNS": {
        "target": "192.0.2.10",
        "IP Version": "IPv4",
        "PTR Records": []
    }
}
```

These examples show the general structure. Actual results depend on DNS responses and network availability.

## 7. Module Execution

The main EnumRecon application initializes the DNS enumeration module using the validated target.

```python
dns_enum = DNSEnum(result["target"])
all_results["DNS"] = dns_enum.run_all()
```

**Execution explanation:**

1. The validated target is passed to the `DNSEnum` constructor.
2. The constructor initializes the resolver and attempts zone discovery when appropriate.
3. The `run_all()` method determines the target type.
4. The relevant DNS enumeration methods are executed.
5. The returned information is stored in `all_results["DNS"]`.
6. The main program can later use the collected data during result consolidation and PDF report generation.

## 8. DNS Enumeration Workflow

<div align="center">

### DNSEnum – DNS INFORMATION GATHERING

**Domain and IP-Based DNS Reconnaissance**

<table>
  <tr>
    <td align="center">
      <b>INITIALIZE DNSEnum</b><br>
      <sub>Accept target and configure DNS resolver</sub>
    </td>
  </tr>
  <tr><td align="center">↓</td></tr>
  <tr>
    <td align="center">
      <b>IDENTIFY TARGET TYPE</b><br>
      <sub>Determine whether the target is a domain or an IP address</sub>
    </td>
  </tr>
  <tr><td align="center">↓</td></tr>
  <tr>
    <td align="center">
      <b>DOMAIN OR IP ENUMERATION</b><br>
      <sub>Execute the appropriate DNS reconnaissance tasks</sub>
    </td>
  </tr>
  <tr><td align="center">↓</td></tr>
</table>

<table>
  <tr>
    <td align="center"><b>DOMAIN TARGET</b></td>
    <td align="center"><b>IP TARGET</b></td>
  </tr>
  <tr>
    <td align="center">
      DNS Record Enumeration<br>
      <sub>A, AAAA, CNAME, TXT, MX, NS, SOA, CAA</sub>
    </td>
    <td align="center">
      Reverse DNS Lookup<br>
      <sub>PTR records and IP version</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      Nameserver Enumeration<br>
      <sub>IPv4, IPv6 and AA flag checks</sub>
    </td>
    <td align="center">
      <sub>Domain-specific checks are skipped</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      DNS Zone Transfer<br>
      <sub>AXFR testing</sub>
    </td>
    <td align="center">
      <sub>Reverse DNS results collected</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      DNSSEC Analysis<br>
      <sub>DNSSEC records and AD flag</sub>
    </td>
    <td align="center"><sub>—</sub></td>
  </tr>
</table>

<table>
  <tr><td align="center">↓</td></tr>
  <tr>
    <td align="center">
      <b>RESULT CONSOLIDATION</b><br>
      <sub>Collect method outputs and execution status</sub>
    </td>
  </tr>
  <tr><td align="center">↓</td></tr>
  <tr>
    <td align="center">
      <b>RETURN DNS ENUMERATION RESULTS</b><br>
      <sub>Structured dictionary returned to the main EnumRecon application</sub>
    </td>
  </tr>
</table>

</div>

## 9. Error Handling

The module handles common DNS-related exceptions using the `dnspython` exception classes.

| Exception | Description |
|---|---|
| `dns.resolver.NoAnswer` | No requested DNS records were returned. |
| `dns.resolver.NXDOMAIN` | The queried domain does not exist. |
| `dns.resolver.NoNameservers` | No usable DNS nameservers were available. |
| `dns.resolver.LifetimeTimeout` | The DNS query exceeded its configured lifetime. |
| `dns.exception.DNSException` | General DNS-related error. |
| `OSError` | Operating-system or network-level error during direct communication. |
| `ValueError` | Invalid IP address or an incompatible target type. |

Each enumeration method handles relevant errors and returns the information it could collect.

## 10. Important Limitations

- DNS responses depend on the configured resolver and network connectivity.
- Some DNS records may not be publicly accessible.
- DNS zone discovery may fail for certain domain configurations.
- Nameserver authoritative checks depend on direct DNS communication.
- AXFR testing may fail because of firewall rules, network restrictions, or nameserver configuration.
- DNSSEC record presence does not establish complete cryptographic validation.
- The AD flag depends on the behavior and trustworthiness of the configured resolver.
- Reverse DNS results are only available when PTR records have been configured.

## 11. Responsible Use

DNSEnum is intended for authorized security assessments, educational labs, and reconnaissance of systems for which permission has been granted.

DNS zone transfer testing should only be performed against authorized targets. Do not use the module to access or collect information from systems without appropriate authorization.

## 12. Conclusion

The `DNSEnum` module provides the DNS information-gathering component of EnumRecon. It combines DNS record enumeration, nameserver analysis, reverse DNS lookup, zone transfer testing, and DNSSEC-related checks into a single modular workflow.

By returning structured results, DNSEnum allows the main EnumRecon application to consolidate DNS findings with subdomain discovery, network scanning, and web enumeration results for automated reporting.
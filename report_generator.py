"""
EnumRecon PDF Report Generator
Usage:
    from report_generator import generate_pdf_report
    generate_pdf_report(all_results, target)

Install dependency:
    pip install reportlab
"""

import re
from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape


def generate_pdf_report(all_results, target, output_dir="reports"):
    """Generate a structured PDF report from EnumRecon module results."""

    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table,
            TableStyle, HRFlowable,
        )
    except ImportError as error:
        raise ImportError(
            "ReportLab is required. Install it using: pip install reportlab"
        ) from error

    if not isinstance(all_results, dict):
        raise TypeError("all_results must be a dictionary.")

    generated_at = datetime.now()
    safe_target = re.sub(r"[^a-zA-Z0-9._-]", "_", str(target))
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    report_path = output_path / (
        f"EnumRecon_Report_{safe_target}_{generated_at:%Y%m%d_%H%M%S}.pdf"
    )

    page_width, page_height = A4
    doc = SimpleDocTemplate(
        str(report_path), pagesize=A4,
        rightMargin=17 * mm, leftMargin=17 * mm,
        topMargin=23 * mm, bottomMargin=19 * mm,
        title=f"EnumRecon Reconnaissance Report - {target}",
        author="EnumRecon",
        subject=f"Reconnaissance report for {target}",
    )

    # Theme
    navy = colors.HexColor("#17365D")
    blue = colors.HexColor("#24527A")
    grey = colors.HexColor("#5B6573")
    border = colors.HexColor("#D5DCE5")
    pale = colors.HexColor("#F3F6FA")

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ERCoverTitle", parent=styles["Title"],
        fontName="Helvetica-Bold", fontSize=29, leading=35,
        alignment=TA_CENTER, textColor=navy, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        name="ERCoverSubtitle", parent=styles["Normal"],
        fontSize=12, leading=18, alignment=TA_CENTER,
        textColor=grey, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        name="ERCoverMeta", parent=styles["Normal"],
        fontSize=9.5, leading=15, alignment=TA_CENTER,
        textColor=grey,
    ))
    styles.add(ParagraphStyle(
        name="ERSection", parent=styles["Heading1"],
        fontName="Helvetica-Bold", fontSize=17, leading=22,
        textColor=navy, spaceBefore=10, spaceAfter=9,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="ERSubsection", parent=styles["Heading2"],
        fontName="Helvetica-Bold", fontSize=11.5, leading=15,
        textColor=blue, spaceBefore=9, spaceAfter=5,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="ERMinor", parent=styles["Heading3"],
        fontName="Helvetica-Bold", fontSize=9.2, leading=12,
        textColor=navy, spaceBefore=6, spaceAfter=3,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="ERBody", parent=styles["BodyText"],
        fontName="Helvetica", fontSize=8.4, leading=12,
        textColor=colors.HexColor("#202833"), spaceAfter=4,
        splitLongWords=1, wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        name="ERSmall", parent=styles["BodyText"],
        fontName="Helvetica", fontSize=7.4, leading=10,
        textColor=grey, spaceAfter=3, splitLongWords=1,
        wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        name="ERHeaderCell", parent=styles["Normal"],
        fontName="Helvetica-Bold", fontSize=7.6, leading=9.5,
        textColor=colors.white,
    ))
    styles.add(ParagraphStyle(
        name="ERCell", parent=styles["Normal"],
        fontName="Helvetica", fontSize=7.4, leading=9.5,
        textColor=colors.HexColor("#202833"),
        splitLongWords=1, wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        name="ERCode", parent=styles["Code"],
        fontName="Courier", fontSize=6.8, leading=8.5,
        textColor=colors.HexColor("#263238"),
        leftIndent=4, rightIndent=4, spaceAfter=3,
        splitLongWords=1, wordWrap="CJK",
    ))

    story = []

    # General helpers
    def label(value):
        return str(value).replace("_", " ").replace("-", " ").strip().title()

    def redact(value):
        """Remove cookie and common secret values from report text."""
        text = str(value)
        text = re.sub(
            r"(?im)(Set-Cookie\s*:\s*[^=\r\n;]+)=([^;\r\n]*)",
            r"\1=[REDACTED]", text,
        )
        text = re.sub(
            r"(?i)\b(authorization\s*:\s*(?:bearer|basic)\s+)[^\s,;]+",
            r"\1[REDACTED]", text,
        )
        text = re.sub(
            r"(?i)\b(password|passwd|token|access_token|api_key|secret)"
            r"(\s*[=:]\s*)['\"]?[^'\"\s,;]+",
            r"\1\2[REDACTED]", text,
        )
        return text

    def value_text(value):
        if value is None:
            return "Not available"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return redact(value)

    def para(value, style="ERBody"):
        text = escape(value_text(value))
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return Paragraph(text.replace("\n", "<br/>"), styles[style])

    def add_text(value, style="ERBody"):
        """Split long lines so they can wrap and paginate safely."""
        text = value_text(value)
        for line in text.splitlines() or [text]:
            if not line:
                story.append(para(""))
                continue
            while len(line) > 1000:
                cut = line.rfind(" ", 0, 1000)
                if cut < 250:
                    cut = 1000
                story.append(para(line[:cut], style))
                line = line[cut:].lstrip()
            if line:
                story.append(para(line, style))

    def heading(text, level=2):
        style = "ERSubsection" if level == 2 else "ERMinor"
        story.append(Paragraph(escape(str(text)), styles[style]))

    def make_table(headers, rows, widths=None):
        data = [[para(item, "ERHeaderCell") for item in headers]]
        if rows:
            for row in rows:
                data.append([
                    item if isinstance(item, Paragraph)
                    else para(item, "ERCell")
                    for item in row
                ])
        else:
            empty = [para("No data recorded.", "ERCell")]
            empty.extend(para("", "ERCell") for _ in headers[1:])
            data.append(empty)

        table = Table(
            data, colWidths=widths, repeatRows=1,
            hAlign="LEFT", splitByRow=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy),
            ("GRID", (0, 0), (-1, -1), 0.35, border),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, pale]),
        ]))
        return table

    def add_table(headers, rows, widths=None):
        story.append(make_table(headers, rows, widths))
        story.append(Spacer(1, 6))

    def items(value):
        if value is None:
            return []
        if isinstance(value, set):
            return sorted(value, key=str)
        if isinstance(value, (list, tuple)):
            return list(value)
        return [value]

    def add_list(title, values, column="Value"):
        heading(title, 3)
        values = items(values)
        if values:
            add_table([column], [[str(v)] for v in values], [166 * mm])
        else:
            add_text("No entries recorded.", "ERSmall")

    def add_key_values(mapping, omit=()):
        if not isinstance(mapping, dict):
            add_text(mapping)
            return
        rows = []
        for key, value in mapping.items():
            if key in omit or isinstance(value, (dict, list, tuple, set)):
                continue
            rows.append([label(key), value_text(value)])
        if rows:
            add_table(["Field", "Value"], rows, [48 * mm, 118 * mm])

    def generic(data, depth=0):
        """Readable fallback for data fields not handled by a module formatter."""
        if depth > 8:
            add_text("Nested result depth limit reached.", "ERSmall")
        elif isinstance(data, dict):
            if not data:
                add_text("No data recorded.", "ERSmall")
                return
            scalar, nested = [], []
            for key, value in data.items():
                if isinstance(value, (dict, list, tuple, set)):
                    nested.append((key, value))
                else:
                    scalar.append([label(key), value_text(value)])
            if scalar:
                add_table(["Field", "Value"], scalar, [48 * mm, 118 * mm])
            for key, value in nested:
                heading(label(key), 3)
                generic(value, depth + 1)
        elif isinstance(data, (list, tuple, set)):
            values = items(data)
            if values and all(not isinstance(v, (dict, list, tuple, set)) for v in values):
                add_list("Entries", values)
            elif not values:
                add_text("No entries recorded.", "ERSmall")
            else:
                for index, value in enumerate(values, 1):
                    heading(f"Entry {index}", 3)
                    generic(value, depth + 1)
        else:
            add_text(data)

    # DNS module
    def render_dns(data):
        heading("DNS Records")
        records = data.get("DNS Records", data.get("dns_records", {}))
        rows = []
        if isinstance(records, dict):
            for record_type, values in records.items():
                for value in items(values):
                    rows.append([record_type, value_text(value)])
        if rows:
            add_table(["Record Type", "Record Value"], rows, [35 * mm, 131 * mm])
        else:
            add_text("No DNS records returned.")

        ns = data.get("Nameserver Enumeration", data.get("nameserver_enumeration", {}))
        if ns:
            heading("Nameserver Enumeration")
            ns_rows = []
            if isinstance(ns, dict):
                for server, details in ns.items():
                    details = details if isinstance(details, dict) else {}
                    ns_rows.append([
                        server,
                        ", ".join(map(str, items(details.get("IPv4")))) or "-",
                        ", ".join(map(str, items(details.get("IPv6")))) or "-",
                        value_text(details.get("authoritative", "Unknown")),
                    ])
            add_table(
                ["Nameserver", "IPv4", "IPv6", "Authoritative"],
                ns_rows, [43 * mm, 42 * mm, 48 * mm, 33 * mm],
            )

        known = {
            "DNS Records", "dns_records", "Nameserver Enumeration",
            "nameserver_enumeration",
        }
        for key in ("Zone Transfer", "DNSSEC Analysis", "Reverse DNS"):
            if key in data:
                heading(key)
                generic(data[key])
                known.add(key)
        extra = {k: v for k, v in data.items() if k not in known}
        if extra:
            heading("Additional DNS Results")
            generic(extra)

    # Subdomain module
    def render_subdomains(data):
        preferred = [
            "Search Engines", "Certificate Transparency",
            "DNS Brute Force", "Permutations", "all_subdomains",
        ]
        handled = set()
        for key in preferred:
            if key in data:
                handled.add(key)
                title = "All Discovered Subdomains" if key == "all_subdomains" else label(key)
                add_list(title, data[key], "Subdomain")

        for key in ("DNS Resolution", "Takeover Analysis"):
            if key not in data:
                continue
            handled.add(key)
            heading(label(key))
            value = data[key]
            if isinstance(value, dict) and value:
                rows = []
                for host, details in value.items():
                    if isinstance(details, dict):
                        summary = "; ".join(
                            f"{label(k)}: {value_text(v)}"
                            for k, v in details.items()
                        )
                    else:
                        summary = value_text(details)
                    rows.append([host, summary])
                add_table(["Subdomain", "Details"], rows, [58 * mm, 108 * mm])
            else:
                add_text("No results recorded.", "ERSmall")

        extra = {k: v for k, v in data.items() if k not in handled}
        if extra:
            heading("Additional Subdomain Results")
            generic(extra)

    # Nmap module
    def scan_hosts(scan_result):
        if not isinstance(scan_result, dict):
            return []
        hosts = scan_result.get("hosts", [])
        return hosts if isinstance(hosts, list) else []

    def address_of(host):
        addresses = items(host.get("addresses", []))
        values = []
        for address in addresses:
            if isinstance(address, dict):
                values.append(str(address.get("address", "")))
            else:
                values.append(str(address))
        return ", ".join(v for v in values if v) or "Unknown"

    def render_nmap(data):
        scan_sections = [
            ("Common Ports", "Common Port Scan"),
            ("Service Detection", "Service Detection"),
            ("OS Detection", "OS Detection"),
            ("NSE Enumeration", "NSE Script Enumeration"),
        ]
        handled = set()

        for key, title in scan_sections:
            if key not in data:
                continue
            handled.add(key)
            result = data[key]
            heading(title)
            if not isinstance(result, dict):
                generic(result)
                continue
            if result.get("error"):
                add_text(f"Scan error: {result.get('error')}")
            hosts = scan_hosts(result)
            if not hosts:
                add_text("No host records returned.", "ERSmall")

            for index, host in enumerate(hosts, 1):
                if not isinstance(host, dict):
                    continue
                heading(f"Host {index}: {address_of(host)}", 3)
                port_rows, scripts = [], []
                for port in items(host.get("ports", [])):
                    if not isinstance(port, dict):
                        continue
                    service = port.get("service") or {}
                    if not isinstance(service, dict):
                        service = {}
                    service_text = " ".join(
                        str(service.get(field))
                        for field in ("name", "product", "version")
                        if service.get(field)
                    ) or "Unknown"
                    port_rows.append([
                        f"{port.get('port', '?')}/{port.get('protocol', 'tcp')}",
                        port.get("state", "unknown"),
                        service_text,
                        port.get("reason", "-"),
                    ])
                    for script in items(port.get("scripts", [])):
                        if isinstance(script, dict):
                            scripts.append(script)
                if port_rows:
                    add_table(
                        ["Port", "State", "Service / Version", "Reason"],
                        port_rows, [25 * mm, 25 * mm, 82 * mm, 34 * mm],
                    )
                os_info = items(host.get("os", []))
                if os_info:
                    heading("OS Detection Results", 3)
                    generic(os_info)
                if scripts:
                    heading("NSE Script Output", 3)
                    for script in scripts:
                        heading(script.get("id", "NSE Script"), 3)
                        add_text(script.get("output", ""), "ERCode")

        for key in ("port_analysis", "open_ports", "services"):
            if key not in data:
                continue
            handled.add(key)
            heading(label(key))
            value = data[key]
            if key == "port_analysis" and isinstance(value, dict):
                rows = [
                    [label(category), ", ".join(map(str, items(ports))) or "-"]
                    for category, ports in value.items()
                ]
                add_table(["Category", "Ports"], rows, [48 * mm, 118 * mm])
            elif isinstance(value, dict):
                rows = []
                for port_name, details in value.items():
                    details = details if isinstance(details, dict) else {}
                    service = details.get("service", details)
                    if isinstance(service, dict):
                        description = " / ".join(
                            str(service.get(k))
                            for k in ("name", "product", "version")
                            if service.get(k)
                        ) or "Unknown"
                    else:
                        description = value_text(service)
                    rows.append([
                        port_name, details.get("state", "-"), description,
                    ])
                add_table(["Port", "State", "Service"], rows,
                          [35 * mm, 30 * mm, 101 * mm])
            else:
                generic(value)

        extra = {k: v for k, v in data.items() if k not in handled}
        if extra:
            heading("Additional Nmap Results")
            generic(extra)

    # Web module
    def render_web(data):
        if "web_access" in data:
            heading("HTTP Accessibility")
            add_key_values(data["web_access"])

        if "http_headers" in data:
            heading("HTTP Response Headers")
            result = data["http_headers"]
            if isinstance(result, dict):
                headers = result.get("headers", {})
                rows = []
                if isinstance(headers, dict):
                    for name, value in headers.items():
                        if str(name).lower() == "set-cookie":
                            value = "[REDACTED - cookie value omitted]"
                        rows.append([name, value_text(value)])
                if rows:
                    add_table(["Header", "Value"], rows, [48 * mm, 118 * mm])
                add_key_values(result, omit={"headers"})

        if "technologies" in data:
            heading("Technology Detection")
            result = data["technologies"]
            if isinstance(result, dict):
                add_list("Detected Technologies", result.get("technologies", []), "Technology")
                add_key_values(result, omit={"technologies"})
            else:
                generic(result)

        if "security_headers" in data:
            heading("Security Header Assessment")
            result = data["security_headers"]
            headers = result.get("headers", result) if isinstance(result, dict) else {}
            rows = []
            if isinstance(headers, dict):
                for name, details in headers.items():
                    if isinstance(details, dict):
                        rows.append([
                            name, details.get("description", "-"),
                            "Present" if details.get("present") else "Missing",
                            details.get("value") or "-",
                        ])
                    else:
                        rows.append([name, "-", value_text(details), "-"])
            add_table(
                ["Header", "Purpose", "Status", "Value"],
                rows, [39 * mm, 43 * mm, 27 * mm, 57 * mm],
            )
            if isinstance(result, dict):
                add_key_values(result, omit={"headers"})

        if "robots_sitemap" in data:
            heading("Robots.txt and Sitemap")
            resources = data["robots_sitemap"]
            if isinstance(resources, dict):
                for path, details in resources.items():
                    heading(path, 3)
                    if not isinstance(details, dict):
                        generic(details)
                        continue
                    add_table(
                        ["Property", "Result"],
                        [
                            ["Found", value_text(details.get("found"))],
                            ["HTTP Status", value_text(details.get("status_code"))],
                        ],
                        [48 * mm, 118 * mm],
                    )
                    if details.get("urls"):
                        add_list("URLs listed", details["urls"], "URL")
                    if details.get("content"):
                        heading("Resource Content", 3)
                        add_text(details["content"], "ERCode")

        if "crawl" in data:
            heading("Website Crawl")
            crawl = data["crawl"]
            if isinstance(crawl, dict):
                for key in ("visited_pages", "discovered_urls"):
                    if key in crawl:
                        add_list(label(key), crawl[key], "URL")
                for key in ("forms", "parameters", "javascript_files"):
                    if key in crawl:
                        heading(label(key), 3)
                        generic(crawl[key])
                extra = {
                    k: v for k, v in crawl.items()
                    if k not in {
                        "visited_pages", "discovered_urls", "forms",
                        "parameters", "javascript_files",
                    }
                }
                if extra:
                    generic(extra)
            else:
                generic(crawl)

        for key, title in (
            ("ssl_analysis", "SSL / TLS Analysis"),
            ("misconfiguration_checks", "Web Misconfiguration Checks"),
        ):
            if key not in data:
                continue
            heading(title)
            result = data[key]
            if key == "misconfiguration_checks" and isinstance(result, dict):
                findings = result.get("findings", [])
                rows = []
                for finding in items(findings):
                    if isinstance(finding, dict):
                        rows.append([
                            finding.get("path", "-"),
                            finding.get("status_code", "-"),
                            ", ".join(map(str, items(finding.get("indicators", [])))),
                        ])
                if rows:
                    add_table(["Path", "HTTP Status", "Indicators"],
                              rows, [48 * mm, 28 * mm, 90 * mm])
                add_key_values(result, omit={"findings"})
            else:
                generic(result)

        known = {
            "web_access", "http_headers", "technologies",
            "security_headers", "robots_sitemap", "crawl",
            "ssl_analysis", "misconfiguration_checks",
        }
        extra = {k: v for k, v in data.items() if k not in known}
        if extra:
            heading("Additional Web Enumeration Results")
            generic(extra)

    # Cover
    story.append(Spacer(1, 48 * mm))
    story.append(Paragraph("ENUMRECON", styles["ERCoverTitle"]))
    story.append(HRFlowable(
        width="55%", thickness=2, color=blue,
        hAlign="CENTER", spaceBefore=5, spaceAfter=18,
    ))
    story.append(Paragraph("RECONNAISSANCE REPORT", styles["ERCoverSubtitle"]))
    story.append(Spacer(1, 17 * mm))
    story.append(Paragraph(
        f"<b>Target</b><br/>{escape(str(target))}",
        styles["ERCoverMeta"],
    ))
    story.append(Spacer(1, 7 * mm))
    story.append(Paragraph(
        f"<b>Generated</b><br/>{generated_at:%d %B %Y, %H:%M:%S}",
        styles["ERCoverMeta"],
    ))
    story.append(Spacer(1, 22 * mm))
    story.append(Paragraph(
        "DNS ENUMERATION&nbsp;&nbsp; | &nbsp;&nbsp;SUBDOMAIN DISCOVERY"
        "<br/>PORT SCANNING&nbsp;&nbsp; | &nbsp;&nbsp;WEB ENUMERATION",
        styles["ERCoverMeta"],
    ))
    story.append(Spacer(1, 40 * mm))
    story.append(Paragraph("Prepared by EnumRecon", styles["ERCoverMeta"]))
    story.append(PageBreak())

    # Executive summary
    story.append(Paragraph("1. Executive Summary", styles["ERSection"]))
    add_text(f"Target assessed: {target}")
    add_text(f"Report generated: {generated_at:%d %B %Y, %H:%M:%S}")

    module_rows = []
    failed = completed = 0
    for module_name, result in all_results.items():
        has_error = isinstance(result, dict) and bool(result.get("error"))
        status = "Error reported" if has_error else "Results returned"
        failed += int(has_error)
        completed += int(not has_error)
        module_rows.append([label(module_name), status])
    add_table(["Module", "Execution Summary"], module_rows,
              [58 * mm, 108 * mm])

    dns_records = all_results.get("DNS", {}).get("DNS Records", {})
    dns_count = sum(len(items(v)) for v in dns_records.values()) if isinstance(dns_records, dict) else 0
    subdomains = all_results.get("Subdomains", {}).get("all_subdomains", [])
    subdomain_count = len(set(map(str, items(subdomains))))
    nmap_data = all_results.get("Nmap", {})
    open_ports = nmap_data.get("open_ports", {}) if isinstance(nmap_data, dict) else {}
    open_port_count = len(open_ports) if isinstance(open_ports, dict) else 0

    add_table(
        ["Summary Metric", "Count"],
        [
            ["DNS records returned", str(dns_count)],
            ["Unique subdomains returned", str(subdomain_count)],
            ["Open port entries returned", str(open_port_count)],
            ["Modules with top-level errors", str(failed)],
            ["Modules without top-level errors", str(completed)],
        ],
        [90 * mm, 76 * mm],
    )
    add_text(
        "These metrics summarize data returned by the enumeration modules. "
        "They are not, by themselves, a vulnerability assessment or proof "
        "that a security weakness is exploitable.",
        "ERSmall",
    )

    story.append(Paragraph("2. Report Contents", styles["ERSection"]))
    for item in (
        "3. DNS Enumeration",
        "4. Subdomain Enumeration",
        "5. Port Scanning and Service Enumeration",
        "6. Web Enumeration",
        "7. Additional Results",
    ):
        story.append(Paragraph(f"&bull; {escape(item)}", styles["ERBody"]))
    story.append(PageBreak())

    # Render module results
    renderers = [
        ("DNS", "DNS Enumeration", render_dns),
        ("Subdomains", "Subdomain Enumeration", render_subdomains),
        ("Nmap", "Port Scanning and Service Enumeration", render_nmap),
        ("Web", "Web Enumeration", render_web),
    ]
    handled = set()
    section = 3

    for key, title, renderer in renderers:
        if key not in all_results:
            continue
        handled.add(key)
        story.append(Paragraph(
            f"{section}. {escape(title)}", styles["ERSection"]
        ))
        result = all_results[key]
        if isinstance(result, dict) and result.get("error"):
            add_text(f"Module reported an error: {result.get('error')}")
        if isinstance(result, dict):
            renderer(result)
        else:
            generic(result)
        story.append(Spacer(1, 8))
        section += 1

    extras = {k: v for k, v in all_results.items() if k not in handled}
    if extras:
        story.append(Paragraph(
            f"{section}. Additional Results", styles["ERSection"]
        ))
        generic(extras)

    story.append(Spacer(1, 10))
    story.append(HRFlowable(
        width="100%", thickness=0.8, color=border,
        spaceBefore=5, spaceAfter=8,
    ))
    story.append(Paragraph(
        "END OF REPORT",
        ParagraphStyle(
            name="EREnd", parent=styles["Normal"],
            alignment=TA_CENTER, fontName="Helvetica-Bold",
            fontSize=9, textColor=navy,
        ),
    ))

    # Header and footer
    def draw_page(canvas, document):
        canvas.saveState()
        if document.page > 1:
            canvas.setFont("Helvetica-Bold", 7.5)
            canvas.setFillColor(navy)
            canvas.drawString(
                17 * mm, page_height - 13 * mm,
                "ENUMRECON  |  RECONNAISSANCE REPORT",
            )
            canvas.setStrokeColor(border)
            canvas.setLineWidth(0.5)
            canvas.line(
                17 * mm, page_height - 16 * mm,
                page_width - 17 * mm, page_height - 16 * mm,
            )
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(grey)
        canvas.drawString(17 * mm, 10 * mm, "Generated by EnumRecon")
        canvas.drawRightString(
            page_width - 17 * mm, 10 * mm, f"Page {document.page}"
        )
        canvas.restoreState()

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)

    print("\n" + "=" * 60)
    print("          PDF REPORT GENERATED")
    print("=" * 60)
    print(f"[+] Target: {target}")
    print(f"[+] Report: {report_path.resolve()}")
    print("[+] Status: SUCCESS")
    print("=" * 60)

    return str(report_path.resolve())

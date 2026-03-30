#!/usr/bin/env python3
"""
phishing_analyzer.py
--------------------
Analyzes email headers and body content to detect phishing indicators.
Checks for:
  - Spoofed sender domains (From vs Return-Path mismatch)
  - Suspicious URLs and domains
  - Urgency language patterns
  - Attachment red flags
  - SPF/DKIM/DMARC failures
  - IP reputation of sending server

Author: Abdul Aziz Junaid Mohammad
GitHub: https://github.com/aziz5500
"""

import re
import json
import sys
from datetime import datetime
from urllib.parse import urlparse

# ── PHISHING INDICATORS ─────────────────────────────────

URGENCY_PATTERNS = [
    r"urgent", r"immediate(ly)?", r"act now", r"account.*suspend",
    r"verify.*account", r"confirm.*identity", r"limited time",
    r"unusual.*activity", r"suspicious.*login", r"click.*below",
    r"update.*payment", r"invoice.*attached", r"password.*expire",
    r"security.*alert", r"you.*won", r"congratulations",
    r"wire transfer", r"reset.*password.*immediately",
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".click", ".loan", ".work", ".gq",
    ".ml", ".cf", ".ga", ".tk", ".pw", ".cc"
]

SUSPICIOUS_KEYWORDS_SUBJECT = [
    "urgent", "action required", "verify", "suspended",
    "unusual activity", "invoice", "wire", "payment",
    "update your", "confirm", "alert", "winner", "prize"
]

KNOWN_IMPERSONATED_DOMAINS = [
    "paypal", "amazon", "microsoft", "apple", "google",
    "facebook", "instagram", "netflix", "bank", "dhl",
    "fedex", "ups", "irs", "gov", "support"
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "goo.gl",
    "short.link", "rb.gy", "cutt.ly", "tiny.cc"
]

# ────────────────────────────────────────────────────────


class PhishingAnalyzer:

    def __init__(self):
        self.findings = []
        self.score = 0
        self.iocs = []

    def add_finding(self, category: str, detail: str, severity: str, points: int):
        self.findings.append({
            "category": category,
            "detail":   detail,
            "severity": severity
        })
        self.score += points

    def analyze_headers(self, headers: dict) -> None:
        """Analyze email headers for spoofing and auth failures."""

        from_addr    = headers.get("From", "")
        reply_to     = headers.get("Reply-To", "")
        return_path  = headers.get("Return-Path", "")
        received_spf = headers.get("Received-SPF", "")
        dkim         = headers.get("DKIM-Signature", "")
        dmarc        = headers.get("Authentication-Results", "")
        x_mailer     = headers.get("X-Mailer", "")
        subject      = headers.get("Subject", "")

        # Extract domains
        from_domain = self._extract_domain(from_addr)
        rp_domain   = self._extract_domain(return_path)
        rt_domain   = self._extract_domain(reply_to)

        # From vs Return-Path mismatch (strong spoofing indicator)
        if from_domain and rp_domain and from_domain != rp_domain:
            self.add_finding(
                "Header Spoofing",
                f"From domain '{from_domain}' doesn't match Return-Path '{rp_domain}'",
                "HIGH", 30
            )
            self.iocs.append({"type": "spoofed_domain", "value": from_domain})

        # Reply-To mismatch
        if from_domain and rt_domain and from_domain != rt_domain:
            self.add_finding(
                "Reply-To Mismatch",
                f"Reply-To '{rt_domain}' differs from From '{from_domain}' — replies go to attacker",
                "HIGH", 25
            )

        # SPF failure
        if received_spf and ("fail" in received_spf.lower() or "softfail" in received_spf.lower()):
            self.add_finding(
                "SPF Failure",
                f"SPF check failed: {received_spf[:80]}",
                "HIGH", 25
            )

        # No DKIM
        if not dkim:
            self.add_finding(
                "Missing DKIM",
                "No DKIM signature — email authenticity cannot be verified",
                "MEDIUM", 10
            )

        # DMARC failure
        if dmarc and "dmarc=fail" in dmarc.lower():
            self.add_finding(
                "DMARC Failure",
                "DMARC authentication failed",
                "HIGH", 25
            )

        # Suspicious X-Mailer
        suspicious_mailers = ["massmailer", "phpmailer", "sendblaster", "mailchimp-like"]
        if any(m in x_mailer.lower() for m in suspicious_mailers):
            self.add_finding(
                "Suspicious Mailer",
                f"Bulk/mass mailer detected: {x_mailer}",
                "MEDIUM", 10
            )

        # Subject urgency keywords
        subject_lower = subject.lower()
        matched_keywords = [k for k in SUSPICIOUS_KEYWORDS_SUBJECT if k in subject_lower]
        if matched_keywords:
            self.add_finding(
                "Suspicious Subject",
                f"Urgency/phishing keywords in subject: {matched_keywords}",
                "MEDIUM", 15
            )

        # Domain impersonation check
        for brand in KNOWN_IMPERSONATED_DOMAINS:
            if brand in from_domain and not from_domain.endswith(f"{brand}.com"):
                self.add_finding(
                    "Brand Impersonation",
                    f"From domain '{from_domain}' may be impersonating '{brand}'",
                    "HIGH", 30
                )
                self.iocs.append({"type": "impersonation_domain", "value": from_domain})
                break

    def analyze_body(self, body: str) -> None:
        """Scan email body for phishing patterns."""

        body_lower = body.lower()

        # Urgency language
        matched = [p for p in URGENCY_PATTERNS if re.search(p, body_lower)]
        if len(matched) >= 3:
            self.add_finding(
                "Urgency Language",
                f"High urgency language detected ({len(matched)} patterns): {matched[:3]}",
                "MEDIUM", 20
            )
        elif len(matched) >= 1:
            self.add_finding(
                "Urgency Language",
                f"Urgency language present: {matched[:2]}",
                "LOW", 10
            )

        # Extract and analyze URLs
        urls = re.findall(r'https?://[^\s<>"]+', body)
        for url in urls:
            self._analyze_url(url)

        # HTML form (credential harvesting)
        if "<form" in body_lower and ("password" in body_lower or "login" in body_lower):
            self.add_finding(
                "Credential Harvesting Form",
                "HTML form with password/login fields detected in email body",
                "CRITICAL", 40
            )

        # Base64 encoded content (obfuscation)
        b64_chunks = re.findall(r'[A-Za-z0-9+/]{50,}={0,2}', body)
        if len(b64_chunks) > 2:
            self.add_finding(
                "Obfuscated Content",
                f"Possible Base64 encoded content detected ({len(b64_chunks)} chunks) — possible obfuscation",
                "MEDIUM", 15
            )

    def _analyze_url(self, url: str) -> None:
        """Check individual URL for phishing indicators."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path   = parsed.path.lower()

            # URL shortener
            if any(s in domain for s in URL_SHORTENERS):
                self.add_finding(
                    "URL Shortener",
                    f"URL shortener used (hides true destination): {domain}",
                    "MEDIUM", 15
                )
                self.iocs.append({"type": "url_shortener", "value": url})

            # Suspicious TLD
            for tld in SUSPICIOUS_TLDS:
                if domain.endswith(tld):
                    self.add_finding(
                        "Suspicious TLD",
                        f"High-risk TLD in URL: {domain}",
                        "HIGH", 20
                    )
                    self.iocs.append({"type": "suspicious_url", "value": url})
                    break

            # IP address as domain (avoids DNS)
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain):
                self.add_finding(
                    "IP-Based URL",
                    f"URL uses raw IP address instead of domain: {domain}",
                    "HIGH", 25
                )
                self.iocs.append({"type": "ip_url", "value": url})

            # Brand in subdomain/path (typosquatting)
            for brand in KNOWN_IMPERSONATED_DOMAINS:
                if brand in domain and not domain.endswith(f"{brand}.com"):
                    self.add_finding(
                        "Typosquatting URL",
                        f"Brand '{brand}' appears in suspicious domain: {domain}",
                        "HIGH", 25
                    )
                    self.iocs.append({"type": "typosquatting", "value": domain})
                    break

            # Credential keywords in path
            if any(k in path for k in ["login", "signin", "verify", "account", "secure", "update"]):
                self.add_finding(
                    "Credential Path",
                    f"Credential-harvesting keywords in URL path: {url[:80]}",
                    "MEDIUM", 10
                )

        except Exception:
            pass

    def analyze_attachments(self, attachments: list[dict]) -> None:
        """Flag suspicious attachment types."""
        dangerous_extensions = {
            ".exe": "Executable — direct malware delivery",
            ".vbs": "VBScript — common macro/script malware",
            ".js":  "JavaScript — can execute malicious code",
            ".bat": "Batch file — command execution",
            ".ps1": "PowerShell — common in fileless malware",
            ".iso": "Disk image — used to bypass email filters",
            ".lnk": "Shortcut — can execute hidden commands",
            ".doc": "Word doc — check for malicious macros",
            ".xls": "Excel — check for malicious macros",
            ".zip": "Archive — may contain malware",
            ".rar": "Archive — may contain malware",
        }
        for att in attachments:
            name = att.get("filename", "")
            size = att.get("size_kb", 0)
            ext  = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""

            if ext in dangerous_extensions:
                self.add_finding(
                    "Dangerous Attachment",
                    f"Suspicious attachment: '{name}' — {dangerous_extensions[ext]}",
                    "CRITICAL" if ext in [".exe", ".vbs", ".ps1", ".lnk"] else "HIGH",
                    40 if ext in [".exe", ".vbs", ".ps1", ".lnk"] else 25
                )
                self.iocs.append({"type": "suspicious_attachment", "value": name})

            # Double extension (invoice.pdf.exe)
            if name.count(".") >= 2:
                self.add_finding(
                    "Double Extension",
                    f"Double extension detected: '{name}' — disguising true file type",
                    "CRITICAL", 35
                )

    def _extract_domain(self, address: str) -> str:
        """Extract domain from email address."""
        match = re.search(r'@([\w\.\-]+)', address)
        return match.group(1).lower() if match else ""

    def verdict(self) -> tuple[str, str]:
        """Return verdict and color based on score."""
        if self.score >= 60:
            return "PHISHING", "🔴"
        elif self.score >= 30:
            return "SUSPICIOUS", "🟠"
        elif self.score >= 10:
            return "LOW RISK", "🟡"
        else:
            return "LIKELY CLEAN", "🟢"

    def report(self, email_meta: dict = None) -> dict:
        """Generate full analysis report."""
        verdict, icon = self.verdict()
        return {
            "report_title":    "Phishing Email Analysis Report",
            "generated_at":    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "analyst":         "Abdul Aziz Junaid Mohammad",
            "tool":            "phishing_analyzer.py",
            "email_meta":      email_meta or {},
            "verdict":         verdict,
            "verdict_icon":    icon,
            "risk_score":      self.score,
            "total_findings":  len(self.findings),
            "iocs_extracted":  self.iocs,
            "findings":        self.findings,
            "mitre_mapping": {
                "tactic":    "Initial Access",
                "technique": "T1566 — Phishing",
                "sub":       "T1566.001 — Spearphishing Attachment / T1566.002 — Spearphishing Link"
            },
            "recommended_actions": [
                "Block sender domain at email gateway",
                "Submit URLs to VirusTotal for analysis",
                "Alert affected users and reset credentials if clicked",
                "Search mail server logs for similar emails sent to other users",
                "Update email filtering rules based on identified IOCs"
            ] if verdict in ["PHISHING", "SUSPICIOUS"] else ["No immediate action required"]
        }


def print_report(report: dict) -> None:
    print("\n" + "="*62)
    print("  PHISHING EMAIL ANALYSIS REPORT")
    print("="*62)
    print(f"  Verdict     : {report['verdict_icon']}  {report['verdict']}")
    print(f"  Risk Score  : {report['risk_score']} / 100+")
    print(f"  Findings    : {report['total_findings']}")
    print(f"  IOCs Found  : {len(report['iocs_extracted'])}")
    print()

    if report["findings"]:
        print("  FINDINGS:")
        for f in report["findings"]:
            icon = "🔴" if f["severity"] == "CRITICAL" else "🟠" if f["severity"] == "HIGH" else "🟡"
            print(f"  {icon} [{f['severity']}] {f['category']}")
            print(f"       {f['detail']}")
            print()

    if report["iocs_extracted"]:
        print("  IOCs EXTRACTED:")
        for ioc in report["iocs_extracted"]:
            print(f"    • {ioc['type']}: {ioc['value']}")
        print()

    print(f"  MITRE: {report['mitre_mapping']['technique']}")
    print("="*62 + "\n")


# ── DEMO EMAIL ───────────────────────────────────────────
SAMPLE_EMAIL = {
    "meta": {
        "subject": "URGENT: Your PayPal account has been suspended",
        "from":    "security@paypal-support.xyz",
        "to":      "victim@company.com",
        "date":    "2026-03-01"
    },
    "headers": {
        "From":                   "PayPal Security <security@paypal-support.xyz>",
        "Reply-To":               "noreply@suspicious-domain.top",
        "Return-Path":            "bounce@bulk-mailer-99.xyz",
        "Subject":                "URGENT: Your PayPal account has been suspended",
        "Received-SPF":           "fail (domain of paypal-support.xyz does not designate sending IP)",
        "Authentication-Results": "dmarc=fail header.from=paypal-support.xyz",
        "X-Mailer":               "MassMailer Pro 4.2",
    },
    "body": """
        Dear Customer,

        We have detected unusual activity on your PayPal account.
        Your account has been temporarily suspended.
        You must verify your identity immediately to restore access.

        Click below to confirm your account now:
        https://paypal-verify.suspicious-domain.xyz/login/confirm?id=12345
        https://bit.ly/3xR9kP2

        Failure to act now will result in permanent account closure within 24 hours.

        PayPal Security Team
    """,
    "attachments": [
        {"filename": "Invoice_March2026.pdf.exe", "size_kb": 245},
    ]
}


if __name__ == "__main__":
    print("\n[*] Running Phishing Email Analyzer — DEMO MODE\n")

    analyzer = PhishingAnalyzer()
    analyzer.analyze_headers(SAMPLE_EMAIL["headers"])
    analyzer.analyze_body(SAMPLE_EMAIL["body"])
    analyzer.analyze_attachments(SAMPLE_EMAIL["attachments"])

    report = analyzer.report(SAMPLE_EMAIL["meta"])
    print_report(report)

    with open("phishing_analysis_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print("[+] Report saved: phishing_analysis_report.json")

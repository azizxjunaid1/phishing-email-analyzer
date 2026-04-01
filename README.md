## 🎣 Phishing Email Analyzer

> Python tool that analyzes email headers, body content, and attachments to detect phishing indicators — mapping findings to MITRE ATT&CK T1566.

**Author:** Abdul Aziz Junaid Mohammad | SOC Analyst | CySA+ Certified  
**LinkedIn:** [linkedin.com/in/azizxjunaid](https://linkedin.com/in/azizxjunaid)  
**Portfolio:** [azizxjunaid-portfolio.netlify.app](https://azizxjunaid-portfolio.netlify.app)

---

## 🎯 What It Detects

| Check | Indicators | Severity |
|-------|-----------|---------|
| Header Spoofing | From ≠ Return-Path domain | HIGH |
| SPF/DKIM/DMARC Failures | Auth header analysis | HIGH |
| Brand Impersonation | Fake PayPal, Amazon, Microsoft domains | HIGH |
| Typosquatting URLs | Brand names in suspicious domains | HIGH |
| URL Shorteners | bit.ly, tinyurl hiding true destination | MEDIUM |
| Suspicious TLDs | .xyz, .top, .click, .tk etc. | HIGH |
| IP-Based URLs | Raw IPs instead of domains | HIGH |
| Urgency Language | "Act now", "Account suspended" patterns | MEDIUM |
| Credential Harvesting Forms | HTML forms with password fields | CRITICAL |
| Dangerous Attachments | .exe, .vbs, .ps1, .lnk files | CRITICAL |
| Double Extensions | invoice.pdf.exe disguise | CRITICAL |

---

## 🚀 Quick Start

```bash
git clone https://github.com/aziz5500/phishing-email-analyzer.git
cd phishing-email-analyzer
python src/phishing_analyzer.py
```

No dependencies needed — runs on Python 3.10+ standard library only.

---

## 📊 Sample Output

```
==============================================================
  PHISHING EMAIL ANALYSIS REPORT
==============================================================
  Verdict     : 🔴  PHISHING
  Risk Score  : 185 / 100+
  Findings    : 9
  IOCs Found  : 5

  FINDINGS:
  🔴 [CRITICAL] Dangerous Attachment
       'Invoice_March2026.pdf.exe' — double extension, disguising true file type

  🔴 [HIGH] Header Spoofing
       From domain 'paypal-support.xyz' doesn't match Return-Path 'bulk-mailer-99.xyz'

  🔴 [HIGH] SPF Failure
       SPF check failed: fail (domain of paypal-support.xyz does not designate...)

  🔴 [HIGH] Brand Impersonation
       From domain 'paypal-support.xyz' may be impersonating 'paypal'

  🔴 [HIGH] Typosquatting URL
       Brand 'paypal' appears in suspicious domain: paypal-verify.suspicious-domain.xyz
  ...
==============================================================
```

---

## 🛡️ MITRE ATT&CK Mapping

| Tactic | Technique | Sub-Technique |
|--------|-----------|--------------|
| Initial Access | T1566 — Phishing | T1566.001 Spearphishing Attachment |
| Initial Access | T1566 — Phishing | T1566.002 Spearphishing Link |
| Defense Evasion | T1036 — Masquerading | T1036.007 Double File Extension |
| Credential Access | T1056 — Input Capture | Credential harvesting forms |

---

## 📄 Output

Generates `phishing_analysis_report.json` with:
- Verdict and risk score
- All findings with severity ratings
- Extracted IOCs (domains, URLs, attachments)
- MITRE ATT&CK mapping
- Recommended response actions

---

## 📫 Contact

- **LinkedIn:** [linkedin.com/in/azizxjunaid](https://linkedin.com/in/azizxjunaid)
- **Portfolio:** [azizxjunaid-portfolio.netlify.app](https://azizxjunaid-portfolio.netlify.app)
- **Email:** mohammadarshad60486@gmail.com

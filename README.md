# Security Write-ups — Akash Patil

Penetration testing and web-application security write-ups. I focus on **web & API exploitation** and on **chaining smaller findings into real impact**. All testing was performed against authorised lab environments; flags are redacted and the emphasis is on methodology and remediation.

- 🔗 **LinkedIn:** https://linkedin.com/in/akash-patil-08a125138
- 🎯 Currently completing the TryHackMe **Jr Penetration Tester** path; active on **Bugcrowd**.

## Write-ups

| Write-up | Vulnerabilities | Impact |
|----------|-----------------|--------|
| [Support Operations Platform — Chaining Five Flaws to RCE](./support-ops-platform-chain-to-rce.md) | Weak creds · `readfile()` LFI (source disclosure) · IDOR/BOLA · broken access control · command injection | Unauth → **RCE** |
| [Recruit — LFI → SQLi → Admin Takeover](./recruit-lfi-sqli-admin-takeover.md) | Local File Inclusion · hardcoded creds · UNION-based SQL Injection · broken access control | Unauth → **Admin** |

## Skills demonstrated

Web & API penetration testing · OWASP Top 10 & API Top 10 · manual exploitation (Burp Suite, SQLMap) · automated scanning (Nmap, Nikto, OpenVAS) · vulnerability chaining · clear reporting with reproduction steps, CVSS-style severity and remediation.

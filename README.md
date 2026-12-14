# Brand Impersonation & Anti-Scanner Cloaking Takedown

![Focus](https://img.shields.io/badge/Focus-Digital%20Risk%20Protection-0f172a)
![Tooling](https://img.shields.io/badge/Tooling-Python%203%20(StdLib)-2563eb)
![Outcome](https://img.shields.io/badge/Outcome-Verified%20NXDOMAIN-15803d)

> **Scope & Ethics:** All reconnaissance and verification in this case study relied strictly on passive Open-Source Intelligence (OSINT) and standard read-only protocol handshakes. No intrusive scanning, exploitation, or unauthorized access was performed. Evidentiary abuse packages were submitted directly to the authoritative registrar, hosting provider, and browser blocklists.

---

## Executive Summary

An active lookalike storefront (`gethempandteaco[.]shop`) was identified impersonating a multi-location retail brand (**Hemp & Tea Co.** / `hempandteaco.com`) to deceive customers and harvest payment details.

Through passive DNS lookups, ICANN RDAP/WHOIS attribution, Certificate Transparency (CT) log analysis, and direct TLS/SNI verification, the upstream infrastructure was mapped—including **anti-scanner TLS cloaking** used to evade automated web sandboxes. Formal abuse reports to upstream providers resulted in registrar-level locking (`transfer prohibited`, `locked`) and full DNS removal (`NXDOMAIN`).

---

## Attribution & Findings

| Layer | Observed Value | Analytical Significance |
| :--- | :--- | :--- |
| **Target Brand** | Hemp & Tea Co. (`hempandteaco.com`) | Established multi-storefront retail business |
| **Lookalike Domain** | `gethempandteaco[.]shop` | Registered `2026-07-03` (`DO18071777-GMO`), inconsistent with brand history |
| **Registrar & DNS** | **Dynadot** (`ns1.dyna-ns.net`, `ns2.dyna-ns.net`) | Authoritative registrar and DNS provider; primary takedown enforcement point |
| **Origin IP & ASN** | `5.255.61.152` — **RASHOST** (`AS219278`) | Direct IPv4 hosting without CDN fronting; abuse contact `dmca@as219278.net` |
| **Certificate Transparency** | Let's Encrypt (`CN=gethempandteaco.shop`, `*.gethempandteaco.shop`) | Wildcard certificate enables unlimited subdomain generation (e.g., `checkout.*`) |
| **Scanner Evasion** | Selective TLS Handshake Drop (`ERR_SSL_PROTOCOL_ERROR`) | Automated scanner (`urlscan.io`) failed TLS handshake while direct SNI succeeded |
| **Final Status** | **`NXDOMAIN`** / **`"transfer prohibited","locked"`** | Verified offline on `2026-12-14` with domain locked against transfers or updates |

---

## Investigation Workflow

1. **Candidate Enumeration & Passive DNS:** Evaluated lookalike candidates (`gethempandteaco.shop`, `hempandteaco.shop`, `hempandteacompany.shop`, `shophempandteaco.com`, `hempandteaco-usa.com`) via `brand_monitor.py`, isolating `gethempandteaco[.]shop` resolving to `5.255.61.152`.
2. **Registrar & ASN Attribution:** Queried ICANN RDAP over HTTPS to attribute the domain to **Dynadot** and mapped `5.255.61.0/24` to **RASHOST (`AS219278`)** via RIPE records.
3. **Certificate Transparency Analysis:** Reviewed **CertSpotter** and **crt.sh** entries to establish baseline certificates for the legitimate brand (`hempandteaco.com`, `www.hempandteaco.com`, `wholesale.hempandteaco.com`) and identified the `*.gethempandteaco.shop` certificate.
4. **TLS Handshake & Cloaking Verification:** Confirmed live TLS with `openssl s_client` and explicit SNI (`Verify return code: 0`):

```text
CONNECTED(00000003)
subject=CN = gethempandteaco.shop
issuer=C = US, O = Let's Encrypt, CN = YE1
SSL handshake has read 3764 bytes and written 386 bytes
Verify return code: 0 (ok)
```

5. **Takedown Execution & Verification:** Submitted structured evidence packages to **Dynadot** (`abuse@dynadot.com`), **RASHOST** (`dmca@as219278.net`), **Google Safe Browsing**, and **Microsoft SmartScreen**, then verified complete takedown:

```text
Mon Dec 14 05:45:50 PM UTC 2026
** server can't find gethempandteaco.shop: NXDOMAIN

"status":["transfer prohibited","locked"]
```

---

## Repository Structure

```text
.
├── README.md               # Case study, methodology, and tool documentation
├── brand_monitor.py        # Zero-dependency CLI tool for DNS & CT log checks
└── evidence/               # Sanitized verification logs and screenshots

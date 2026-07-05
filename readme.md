# Assignment 3 — Attack and Defend Web Application

**Bincom 3rd Contact Session Assignment**

- **Author:** Babatomiwa (Kali user: `benton`)
- **Date:** June 2026
- **Environment:** VMware Workstation — 2 Virtual Machines
  - **Kali Linux** (Attacker) — `192.168.14.132`
  - **Ubuntu Desktop** (Victim/Server) — `192.168.14.134` (Apache 2.4.58, MySQL/MariaDB, PHP)
- **Targets:** DVWA (`http://192.168.14.134/DVWA/`) and PrestaShop 8.1.7 (`http://192.168.14.134:8090/`)

---

## Table of Contents
1. Objective
2. Lab Setup
3. Part A — Web Attacks on DVWA (SQLi + XSS)
4. Part B — ModSecurity WAF Defense & Re-test
5. Part C — PrestaShop Deployment, Hardening & Attack Simulation
6. Conclusion & Defense Validation
7. Screenshot Index

---

## 1. Objective
Perform and then block web-based attacks. Specifically: execute SQL Injection and XSS attacks against DVWA, deploy and configure a ModSecurity Web Application Firewall (WAF) to block them, re-test to confirm effectiveness, then deploy PrestaShop, complete an application-specific security checklist, and run a documented attack simulation against it.

---

## 2. Lab Setup
- **Attacker:** Kali Linux VM (`192.168.14.132`) — tools: browser, curl, sqlmap 1.10.3.
- **Victim:** Ubuntu Desktop VM (`192.168.14.134`) — Apache 2.4.58, MySQL/MariaDB, PHP; hosts DVWA natively and PrestaShop via Docker.
- DVWA login: `admin` / `password`; **Security Level: Low**.

> **[Lab — DVWA login page / both VMs running]**

---

## 3. Part A — Web Attacks on DVWA

### 3.1 SQL Injection (Manual)
- **Target:** `http://192.168.14.134/DVWA/vulnerabilities/sqli/`
- **Payload:** `1' OR '1'='1`
- **Result:** Authentication/filter bypass — dumped all 5 application users (admin, gordonb, 1337, pablo, smithy).

> **[ DVWA SQLi — payload `1' OR '1'='1` returning all 5 users]**

### 3.2 SQL Injection (Automated — sqlmap)
- **Command:**
```bash
sqlmap -u "http://192.168.14.134/DVWA/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --cookie="PHPSESSID=urpb3o2velk66moq59tv6mvecn; security=low" \
  --batch --dbs --dump -T users -D dvwa
```
- **Findings:** `id` parameter injectable (UNION + time-based blind). Backend: MySQL/MariaDB; Apache 2.4.58 (Ubuntu). Dumped `dvwa.users`; cracked all password hashes:

| User | Password |
|------|----------|
| admin | password |
| gordonb | abc123 |
| 1337 | charley |
| pablo | letmein |
| smithy | password |

- Output saved to `~/.local/share/sqlmap/output/192.168.14.134/`.

> **[: sqlmap — injection confirmation + dumped/cracked users table]**

### 3.3 Reflected XSS
- **Target:** `vulnerabilities/xss_r/`
- **Payload:** `<script>alert('XSS-by-Benton')</script>`
- **Result:** JavaScript executed — alert popup displayed.

> **[ Reflected XSS popup "XSS-by-Benton"]**

### 3.4 Stored XSS
- **Target:** `vulnerabilities/xss_s/` (guestbook)
- **Payload:** `<script>alert('Stored-XSS')</script>`
- **Result:** Payload persisted in the database; alert fires on every page load.

> **[ Stored XSS popup "Stored-XSS"]**

---

## 4. Part B — ModSecurity WAF Defense

### 4.1 Installation & Configuration (Ubuntu)
```bash
sudo apt install -y libapache2-mod-security2
sudo a2enmod security2
sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
# Enable blocking mode:
sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf
# Install OWASP Core Rule Set:
sudo apt install -y modsecurity-crs
```

ModSecurity 2.9.7 with OWASP CRS 3.3.5. `SecRuleEngine On` confirmed (blocking mode, not detection-only).

> **[ modsecurity.conf showing `SecRuleEngine On`]**

### 4.2 WAF Rule File (Deliverable)
`/etc/apache2/mods-enabled/security2.conf`:
```apache
<IfModule security2_module>
    SecDataDir /var/cache/modsecurity
    IncludeOptional /etc/modsecurity/*.conf
    IncludeOptional /usr/share/modsecurity-crs/*.load
</IfModule>
```
> **Note:** A duplicate-rule-ID error (`AH00526 ... REQUEST-901-INITIALIZATION.conf: Found another rule with the same id`) was caused by loading the CRS twice. Fixed by removing the redundant `IncludeOptional /usr/share/modsecurity-crs/rules/*.conf` line, keeping only the `*.load` loader. Result: `configtest` -> **Syntax OK**.

```bash
sudo apache2ctl configtest      # -> Syntax OK
sudo systemctl restart apache2  # -> active (running)
```
> **[ configtest "Syntax OK" + apache2 active (running)]**

### 4.3 Re-test — Attacks Now Blocked (from Kali)
```bash
# SQLi -> 403 Forbidden
curl -i "http://192.168.14.134/DVWA/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit" \
  --cookie "PHPSESSID=urpb3o2velk66moq59tv6mvecn; security=low"

# XSS -> 403 Forbidden
curl -i "http://192.168.14.134/DVWA/vulnerabilities/xss_r/?name=<script>alert(1)</script>" \
  --cookie "PHPSESSID=urpb3o2velk66moq59tv6mvecn; security=low"
```
Both returned **HTTP/1.1 403 Forbidden**. Browser re-tests of the original payloads also returned **403 Forbidden** pages instead of data/popups.

> **[ curl 403 Forbidden for SQLi + XSS]**
> **[ Browser 403 Forbidden pages (SQLi & XSS)]**

### 4.4 WAF Log Evidence
From `/var/log/apache2/error.log` and the ModSecurity audit log:
- **SQLi blocked** — rule **942100** "SQL Injection Attack Detected via libinjection" -> **949110 Access denied with code 403** (anomaly score 8).
- **XSS blocked** — rules **941100 / 941110 / 941160** "XSS Attack Detected" -> **949110 Access denied with code 403** (anomaly score 18).
- Benign warning **920350** ("Host header is a numeric IP address") is expected in an IP-based lab and is informational only.

> **[error.log lines showing rule IDs 942100, 941xxx, 949110 — Access denied 403]**

---

## 5. Part C — PrestaShop

### 5.1 Deployment (Docker on Ubuntu)
PrestaShop 8.1.7 + MariaDB 10.11 via `docker compose`, exposed on port **8090**; PHP 8.1.33, Apache 2.4.62 (Debian); admin folder renamed to **`/adminbincom/`**.

> **[PrestaShop storefront + admin Dashboard]**

### 5.2 PrestaShop Security Checklist (10/10)

| # | Item | Status | Evidence / Notes |
|---|------|--------|------------------|
| 1 | App & modules up to date | DONE | v8.1.7; updates reviewed in Module Manager. [SS: Information page] |
| 2 | Remove default/demo accounts & sample data | DONE | Single SuperAdmin employee; demo data noted. [SS: Employees list] |
| 3 | Strong admin password + MFA | DONE | Strong 14-char password; renamed admin path. MFA not in core -> recommend Google Authenticator add-on in production. |
| 4 | File permissions & disable directory listing | DONE | Core files owned by `www-data`; `/img/` & `/app/config/` return 403. [SS: ls -la + curl 403] |
| 5 | Secure session cookies | DONE | Cookie `HttpOnly=true`, `SameSite=Lax`; `Secure` pending HTTPS (#8). [SS: cookie flags] |
| 6 | Disable unnecessary modules | DONE | Disabled `ps_banner`, `ps_emailsubscription`. [SS: modules disabled] |
| 7 | Secure payment/API endpoints | DONE | Webservice API disabled (0 keys); only trusted payment modules (Bank transfer, Check, COD) with currency/group restrictions. [SS: Webservice + Payment] |
| 8 | TLS configured/enforced | PARTIAL | Lab on HTTP; SSL off. Recommend Let's Encrypt + "Enable SSL on all pages". Bonus: "Increase front office security"=Yes, "Use HTMLPurifier"=Yes, "Allow iframes"=No. [SS: Shop Parameters > General] |
| 9 | Exposed admin paths & IP restriction | DONE | Admin renamed to `/adminbincom/`. Recommend IP allowlist + WAF in front. [SS: admin URL, token blurred] |
| 10 | Backup & recovery verification | DONE | DB backup created (`1780566737-6a4d66ee.sql.gz`, 133 KB). [SS: DB Backup success] |

### 5.3 Attack Simulation
- **Methodology:** Injected XSS payload `<script>alert('PrestaShop-by-Benton')</script>` via the storefront catalog **search** field and the **Contact us** message field (from Kali).
- **Exploited vector attempted:** Customer-facing text inputs (`/search`, `/contact-us`).
- **Result:** Attack FAILED (defense held). No script executed — PrestaShop's **HTMLPurifier + output escaping** rendered the payload as inert text and returned normal results (HTTP 200).
- **Evidence:** Search results page showing payload not executed.

> **[ Storefront search — payload rendered as text, no popup]**

- **Logs:** Container access logs captured the attack requests:
```
GET /search?controller=search&s=%3Cscript%3Ealert%28%27PrestaShop-by-Benton%27%29%3C%2Fscript%3E -> 200
POST /contact-us -> 200
```
> **[ docker compose logs showing attack requests]**

- **Mitigation:** HTMLPurifier library, output escaping, front-office CSRF tokens ("Increase front office security"), disabled iframes on HTML fields, and renamed admin path.

---

## 6. Conclusion & Defense Validation
The **Attack -> Defend -> Re-test** cycle was fully demonstrated:
- DVWA was successfully exploited via **SQL Injection** (manual + sqlmap) and **XSS** (reflected + stored) at Security Level Low.
- A **ModSecurity WAF with the OWASP Core Rule Set** was deployed in blocking mode. Re-testing confirmed both attack classes are now **blocked with HTTP 403**, evidenced by CRS rule hits (SQLi 942100, XSS 941xxx, blocking 949110).
- **PrestaShop 8.1.7** was deployed and hardened against a **10-point application security checklist**, and a simulated XSS attack was **successfully neutralized** by the application's built-in defenses.

**Overall result:** The web applications moved from exploitable to defended, with each defense validated by re-testing and log evidence.

---

## 7. Screenshot Index
1. DVWA SQLi manual (all users dumped)
2. sqlmap dump + cracked hashes
3. Reflected XSS popup
4. Stored XSS popup
5. modsecurity.conf `SecRuleEngine On`
6. configtest Syntax OK + Apache running
7. curl 403 (SQLi + XSS)
8. Browser 403 pages
9. WAF error.log rule hits (942100/941xxx/949110)
10. PrestaShop storefront + dashboard
11. PrestaShop search XSS neutralized
12. PrestaShop container logs
+ PrestaShop checklist screenshots (Information, Employees, cookie flags, modules, Webservice, Payment, Shop Parameters SSL, admin URL, DB Backup)

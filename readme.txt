=== Aria Security Suite ===
Contributors: syeedalireza
Donate link: https://aryait.net/
Tags: security, firewall, malware-scanner, login, two-factor
Requires at least: 6.8
Tested up to: 7.1
Requires PHP: 8.2
Stable tag: 1.5.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Standalone WordPress security: local WAF, TOTP 2FA, malware scanner, hardening, live traffic, and an optional Enterprise API.

== Description ==

**Aria Security Suite** is a modular, production-ready security plugin for WordPress. It delivers enterprise-level protection that works **standalone on your server** — and can optionally connect to your own **Enterprise Security API** for centralized WAF decisions, integrity checks, and reporting.

Built with clean PHP architecture (PSR-4), a modern AJAX admin experience, and privacy-first defaults: **no outbound calls until you configure and enable each feature.**

= Why Aria Security Suite? =

* **All-in-one protection** — local WAF, login hardening, TOTP, malware scanning, honeypots, session control, and live traffic monitoring in one plugin.
* **Works without the cloud** — firewall, 2FA, scanners, hardening, audit log, and exports run fully on your site.
* **Zero performance penalty** — heavy scans and log sync run in the background via WP-Cron or Action Scheduler.
* **Privacy by design** — cloud API, Cloudflare, geo lookups, checksums, vulnerability scanning, HIBP, and webhooks are **opt-in only**.
* **Actionable security score** — grades your site A–F from real hardening, not from whether an API is connected.
* **Developer-friendly** — modular codebase, REST API endpoints, WP-CLI (`wp aria`), HMAC-signed API client, and GPL-licensed.

= Setup & Dashboard =

* **3-step Onboarding Wizard** — choose Basic, Medium, or Strict presets in seconds.
* **Security Grade Score (0–100)** — real-time posture analysis with actionable tips.
* **Dashboard Widget & Admin Bar** — security status at a glance from any admin screen.
* **Modern AJAX UI** — fast, reload-free settings with responsive design.

= Login & Authentication =

* **Hide Login Page** — replace `wp-login.php` with a custom secret URL.
* **Passwordless Login (Magic Links)** — secure email-based one-time login tokens.
* **TOTP 2FA** — authenticator-app second factor with backup codes. Works without the Enterprise API. Enroll from your WordPress profile. QR codes are generated locally as SVG.
* **Passkeys / WebAuthn** — register a passkey in the user profile and sign in on `wp-login.php`.
* **Force TOTP by role** — require authenticator setup for selected roles.
* **API email 2FA** — optional second factor via your Enterprise API.
* **Session Manager** — view and remotely destroy active sessions for all users.
* **Concurrent session limit & idle timeout** — cap simultaneous logins and auto-logout idle sessions.
* **Device Fingerprinting** — recognize trusted admin devices.
* **New-device login alerts** — email the account owner when a new browser or country appears.
* **Admin IP allowlist** — restrict administrator sign-in to specific IPs or CIDRs.
* **Geo-login restriction** — allow administrator sign-in only from selected countries.
* **Temporary support access** — create auto-expiring support accounts with one-time login links.
* **Password policy** — minimum length, letters + numbers, optional Have I Been Pwned check (k-anonymity, opt-in).
* **Brute-Force Protection** — rate limiting and automatic IP bans on failed logins.

= Firewall & Network (WAF) =

* **Local Web Application Firewall** — inspects requests on the server for SQLi, XSS, path traversal, and wrapper patterns. No API required.
* **WAF Learning / Monitor-Only mode** — log matches without blocking while you tune rules.
* **IP allowlist / blocklist** — IPs and CIDR ranges, one per line.
* **Custom WAF rules** — block or challenge by path, query, or user-agent.
* **JS challenge page** — lightweight browser check before a hard block, with optional SHA-256 Proof-of-Work.
* **Emergency Lockdown (Under Attack)** — one-click lockdown with session revocation and challenge enforcement.
* **Upload Security Scanner** — block dangerous uploads, double extensions, and embedded PHP/SVG payloads.
* **404 Burst Auto-Ban** — temporarily ban IPs that probe many missing or sensitive URLs.
* **Bad Bot Trap** — advertise a `robots.txt` trap path and ban bots that follow it.
* **Trusted proxy CIDRs** — accept forwarded client IPs only from configured proxies, with optional Cloudflare IP-range sync.
* **Optional API offload** — send WAF decisions to your Enterprise API when configured.
* **Cloudflare Integration** — push banned IPs to the Cloudflare edge firewall (CDN level).
* **Geo-Blocking** — block listed countries or allow only listed countries. Uses CF-IPCountry, then GeoIP, then country.is over HTTPS (24-hour cache).
* **PHP Execution Blocker** — prevent PHP execution in `uploads` via `.htaccess` / `web.config`.
* **User-Agent Filtering** — block known malicious bots and scanners.
* **XML-RPC Control** — leave enabled, allow pingback only, or disable `xmlrpc.php` completely.
* **Virtual patches** — optional extra block rules pulled from the Enterprise API.

= Scanners & Integrity =

* **Heuristic Malware Scanner** — background scan for suspicious patterns, plus a limited database content check.
* **Quarantine / restore** — move suspicious files out of the web root and restore them from the admin UI.
* **File Integrity Monitor** — detect unauthorized changes to core WordPress files.
* **Core file diff & repair** — compare a modified core file with WordPress.org and restore it after MD5 verification.
* **Persistence & rogue admin auditor** — detect unexpected admins, cron jobs, and drop-in persistence.
* **Environment & permissions audit** — review PHP, HTTPS, debug flags, and writable paths.
* **WordPress.org checksums** — compare core and hosted plugin files with official checksums (opt-in).
* **Hash Scanner** — verify file hashes against known-good baselines.
* **Vulnerability Scanner** — optional cloud comparison of installed plugin versions (explicit opt-in).
* **Free CVE & abandoned plugin scanner** — optional WPVulnerability and WordPress.org plugin-health checks (opt-in).

= Spam & Intrusion Prevention =

* **Invisible Honeypots** — comments, registration, login, Contact Form 7, Gravity Forms, WPForms, Elementor, Fluent Forms, and WooCommerce — no CAPTCHA needed.
* **Endpoint rate limits** — REST, comments, password reset, and XML-RPC.
* **Behavioral Analysis** — detect anomalous request patterns.
* **WooCommerce protection** — rate-limit checkout and coupon abuse.
* **Global Ban Sync** — share ban lists when connected to the Enterprise API.

= Monitoring, Logging & Alerts =

* **Live Traffic Monitoring** — real-time request log with IP, path, status codes, and user-agents.
* **Security Events & Audit Log Explorer** — search, filter, and paginate events, with quick Ban/Allow actions.
* **14-day Threat Trends** — native SVG chart of recent security events.
* **Active Lockouts Manager** — review and clear current IP lockouts.
* **Critical Settings & Admin Guard** — alert on sensitive option, plugin, and administrator changes.
* **Admin audit log** — plugin, user, role, and Aria setting changes.
* **Weekly email digest** — score and event counts to the site admin email.
* **Local CSV / HTML export** — download events or open a local report without the API.
* **Encrypted local backup** — snapshot of Aria settings and recent events.
* **Settings JSON export/import** — move non-secret plugin settings between sites.
* **SQL Query Analyzer** — surface slow or suspicious database queries.
* **Log Rotation** — automatic cleanup with configurable retention.
* **Webhooks** — instant alerts to **Slack**, **Telegram**, or custom JSON endpoints, with alert cooldown.
* **Central Reporting** — signed log export to your Enterprise API.
* **Encrypted Cloud Backup Requests** — trigger cloud backups from the admin panel when the API is configured.

= Hardening & Headers =

* **Disable the theme/plugin file editor** (`DISALLOW_FILE_EDIT`).
* **Block user enumeration** — `?author=1` and `/wp/v2/users` for guests.
* **Lock anonymous REST API** — with an allowlist for commerce and form plugins.
* **Disable application passwords**.
* **FORCE_SSL_ADMIN** and secure auth cookies.
* **Security Headers** — CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
* **CSP Report-Only & violation collector** — try a Content-Security-Policy without blocking, and review collected reports.
* **Table Prefix Advisor** — guidance for safer database prefixes.
* **Crypto Vault** — secure storage for API secrets and TOTP material.

= Multisite & WP-CLI =

* **Network admin screen** — per-site security scores and baseline hardening across the network.
* **WP-CLI** — `wp aria score`, `wp aria scan`, `wp aria checksums`, `wp aria ban add|remove <ip>`, `wp aria export`, `wp aria events`, `wp aria health`, `wp aria lockouts`, `wp aria unblock`, `wp aria persistence`, `wp aria temp-access`, `wp aria repair`, `wp aria settings`, `wp aria lockdown`, `wp aria plugin-health`.

= Optional Enterprise API =

Connect your own API endpoint for WAF offload, heartbeat health checks, hash verification, ban reporting, quota lookups, virtual patches, and vulnerability intelligence. Credentials are stored encrypted; every request is signed with **HMAC-SHA256**.

**Developer:** [Alireza Aminzadeh](https://github.com/alireza-aminzadeh) ([syeedalireza](https://profiles.wordpress.org/syeedalireza/))  
**Websites:** [aryait.net](https://aryait.net/) · [ariacoder.ir](https://ariacoder.ir/)  
**GitHub:** [github.com/alireza-aminzadeh/aria-security-suite](https://github.com/alireza-aminzadeh/aria-security-suite)

== Installation ==

1. Upload the `aria-security-suite` folder to `/wp-content/plugins/`.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Complete the **Onboarding Wizard** (opens automatically on first activation).
4. Review your **Security Score** on the dashboard and apply recommended fixes.
5. Open **Users → Profile** to enroll in TOTP 2FA or register a passkey.
6. *(Optional)* Enter API Base URL, Site ID, and Secret Key under **Connection & API** for cloud features.

= MU-Plugin early load (optional) =

Copy `extras/aria-security-suite-mu-loader.php` to `wp-content/mu-plugins/` to load protection before regular plugins. Do not activate the plugin twice.

= Action Scheduler (recommended) =

For more reliable background jobs than WP-Cron alone:

`composer require woocommerce/action-scheduler`

== Screenshots ==

1. Security dashboard with grade score and threat overview
2. Onboarding wizard — 3-step setup
3. Live traffic monitoring panel
4. Firewall and Cloudflare settings
5. Session manager — active devices list

== External services ==

This plugin may connect to third-party or external services **only when you explicitly enable and configure the related feature**. No outbound tracking or data collection occurs by default.

= Enterprise Security API (optional) =

When you enter an API Base URL, Site ID, and Secret Key under **API & Connection**, the plugin can send signed requests to your configured Enterprise Security API for features such as WAF decisions, heartbeat health checks, hash integrity verification, ban reporting, quota lookups, virtual patches, and (if opted in) vulnerability scanning.

**Data sent:** Request metadata (IP, path, HTTP method, user-agent, query parameter names), security event logs, file hashes, and—only when the Vulnerability Scanner opt-in is enabled—installed plugin slugs and versions.

**When:** Only after credentials are saved and the relevant feature is turned on. Heartbeat runs on WP-Cron when the API is configured. Plugin inventory is sent only when the Vulnerability Scanner opt-in is enabled.

**Service provider:** Your own Enterprise Security API endpoint (URL you provide). You are responsible for that service's terms and privacy policy.

= Cloudflare API (optional) =

When **Cloudflare integration** is enabled and you provide a Zone ID and API token, the plugin calls the Cloudflare API to create firewall access rules that block malicious IP addresses at the CDN edge.

**Data sent:** IP addresses of blocked visitors and a short note identifying the block source.

**When:** Only after you enable Cloudflare integration and supply credentials, and only when a local security rule triggers an IP ban.

**Service provider:** Cloudflare, Inc. — [Terms of Use](https://www.cloudflare.com/website-terms/), [Privacy Policy](https://www.cloudflare.com/privacypolicy/).

= country.is (optional) =

When **Geo-Blocking** is enabled and you configure a country list, the plugin queries `https://api.country.is/` to resolve a visitor's country code from their IP address if Cloudflare or a local GeoIP source is not available.

**Data sent:** The visitor's IP address.

**When:** Only when Geo-Blocking is enabled, a country list is configured, and the country for an IP is not already cached locally (results are cached for 24 hours).

**Service provider:** Country (Line of Flight) — [country.is](https://country.is/). The service states that it does not log lookup requests.

= WordPress.org checksums (optional) =

When **checksum verification** is enabled, the plugin downloads official checksums from WordPress.org to compare core and hosted plugin files on your server.

**Data sent:** WordPress version, locale, and (for plugins) slug + version in the request URL.

**When:** Only when checksum verification is enabled (off by default).

**Service provider:** WordPress.org — [Privacy Policy](https://wordpress.org/about/privacy/).

= Have I Been Pwned (optional) =

When the **breached password check** is enabled, the plugin sends the first 5 characters of a SHA-1 password hash (k-anonymity) to the Pwned Passwords API.

**Data sent:** SHA-1 hash prefix only (not the password).

**When:** Only after you enable the option, and only when a password is being set or changed.

**Service provider:** Have I Been Pwned — [Privacy](https://haveibeenpwned.com/Privacy).

= Cloudflare official IP ranges (optional) =

When **Sync official Cloudflare IPv4/IPv6 ranges** is enabled (or triggered manually), the plugin fetches the public IP lists from `https://www.cloudflare.com/ips-v4` and `https://www.cloudflare.com/ips-v6` so forwarded IP headers are accepted only from verified Cloudflare edge servers.

**Data sent:** None (standard GET request to public static IP lists).

**Service provider:** Cloudflare, Inc. — [Terms of Use](https://www.cloudflare.com/website-terms/), [Privacy Policy](https://www.cloudflare.com/privacypolicy/).

= WordPress.org Core SVN & Plugin Info API (optional / on-demand) =

When an administrator clicks **View diff** or **Repair from WordPress.org** on a modified core file, the plugin downloads the official file from `https://core.svn.wordpress.org/tags/<version>/...` and verifies its MD5 against official WordPress.org core checksums before displaying a diff or restoring the file. When the free **Vulnerability & Abandoned Plugin Scanner** opt-in is enabled, the plugin also queries `https://api.wordpress.org/plugins/info/1.2/` to detect closed or unmaintained plugins (>2 years without updates).

**Data sent:** WordPress version and installed plugin slugs.

**Service provider:** WordPress.org — [Privacy Policy](https://wordpress.org/about/privacy/).

= WPVulnerability API (optional) =

When the standalone **Free Vulnerability & Abandoned Plugin Scanner** opt-in is enabled (off by default), the plugin queries `https://www.wpvulnerability.net/plugin/<slug>/` to check installed plugin versions against publicly disclosed CVEs without requiring an API key.

**Data sent:** Installed plugin slugs (results cached locally for 12 hours).

**Service provider:** WPVulnerability — [About & Terms](https://www.wpvulnerability.com/).

= User-configured webhooks (optional) =

When you add Slack, Telegram, or generic webhook URLs under **Alerts & Notifications**, the plugin POSTs JSON alert payloads to those URLs when security events occur.

**Data sent:** Alert severity, message text, and contextual fields (e.g., IP address, event type).

**When:** Only after you save a webhook URL and a qualifying security event fires.

**Service provider:** The third-party service behind the URL you provide (e.g., Slack, Telegram). See their respective terms and privacy policies.

== Frequently Asked Questions ==

= Does this plugin slow down my site? =

No. Malware scanning, log synchronization, checksums, and integrity checks run in the background using WP-Cron or Action Scheduler. Your front-end TTFB is unaffected.

= Is my data sent anywhere without permission? =

No. Remote API calls, vulnerability scanning, Cloudflare blocking, geo lookups, checksums, Have I Been Pwned, and webhooks are all **opt-in** and remain off until you configure and enable them.

= Does it work without the Enterprise API? =

Yes. Local WAF, TOTP, passkeys, hide login, honeypots, malware scanner, quarantine, session manager, traffic monitoring, hardening, audit log, and exports work fully standalone.

= How do I enable authenticator 2FA? =

Open **Users → Profile**, generate a TOTP secret, add it to your authenticator app, and confirm with a 6-digit code. Store the backup codes shown once. The QR code is generated locally; no third-party QR service is used.

= How do I enable passkeys? =

Open **Users → Profile**, register a passkey, then use the passkey button on `wp-login.php`. Passkeys stay on the device or password manager you choose.

= What if I forget my hidden login URL? =

Rename the plugin folder via FTP/SFTP to disable it, or look up the `ariasesu_hide_login_slug` option in the `wp_options` table.

= How does Cloudflare integration work? =

When the local firewall detects a malicious IP (brute-force, honeypot trigger, etc.), it can automatically push a block rule to Cloudflare — but only if you have enabled integration and provided API credentials.

= Is it compatible with multisite? =

Yes. A network admin screen shows per-site scores and can apply baseline hardening across the network.

= How is the Security Score calculated? =

The score analyzes enabled protections (local WAF, TOTP, hide login, headers, hardening, scanner, audit log, HTTPS) and known misconfigurations, then maps the result to a letter grade A–F. Connecting the Enterprise API is optional and only adds a small bonus.

= Are there WP-CLI commands? =

Yes: `wp aria score`, `wp aria scan`, `wp aria checksums`, `wp aria ban add|remove <ip>`, `wp aria export`, `wp aria events`, `wp aria health`, `wp aria lockouts`, `wp aria unblock`, `wp aria persistence`, `wp aria temp-access`, `wp aria repair`, `wp aria settings`, `wp aria lockdown`, and `wp aria plugin-health`.

== Changelog ==

= 1.5.1 =
* Security: Passkeys now require user verification, reject duplicate credential IDs, bound CBOR parsing, and honor global IP bans.
* Security: Magic-link logins honor global IP bans. Session manager checks per-user capabilities on multisite. Core repair refuses symlinks and writes files atomically.
* Security: Upload scanner inspects sideloads, file tails, and SVGZ. Cloudflare bans can be removed when a lockout is cleared. Geo lookups now use HTTPS via country.is.
* Fixed: Action Scheduler jobs fall back to WP-Cron when Action Scheduler is unavailable. Proof-of-Work challenges survive hourly rotation. Honeypot fields remain valid across midnight UTC.
* Fixed: Live Traffic is off by default. Security score treats HTTPS correctly behind proxies. Persistence reads no longer rewrite baselines or fire duplicate alerts.
* Fixed: Vulnerability and digest schedules are restored automatically. Uninstall removes leftover transients, malware scan metadata, and passkey index usermeta.
* Improved: WooCommerce Store API checkout/coupon rate limits, lockdown AJAX enforcement, and admin visibility of scan results.

= 1.5.0 =
* Security: Fixed strict-types `TypeError` in REST API nonce checks (`RestApi`, `SessionManager`, `HoneypotService`), `is_user_logged_in()` hook timing on `plugins_loaded`, Stored XSS escaping in `admin.js`, client IP header spoofing defaults, Magic Link feature-flag & 2FA bypass, Honeypot fake-login token leak, WAF `wp-cron.php` & URL-encoding bypasses, Brute-Force failed-login counting, Vault v2 key derivation using `wp_salt('auth')`, SSRF hardening (`wp_safe_remote_*`, `redirection => 0`), and CSV formula neutralization.
* Added: Emergency Lockdown (Under Attack) mode with one-click session revocation and PoW enforcement.
* Added: Local pure-PHP SVG QR Code generator for TOTP 2FA enrollment (no third-party API).
* Added: Passkeys / WebAuthn Level 2 (ES256 & RS256) registration in user profiles and sign-in on `wp-login.php`.
* Added: Temporary Support Access accounts with auto-expiring login links and automatic user cleanup.
* Added: SHA-256 browser Proof-of-Work challenge page, WAF Learning/Monitor-Only mode, Upload Security Scanner, 404 Burst Auto-Ban, Bad Bot Trap (`robots.txt`), Geo-Login Restriction, and Trusted Proxy CIDR / Cloudflare IP range sync.
* Added: Security Events & Audit Log Explorer (search, filter, paginate, quick Ban/Allow), native SVG 14-day Threat Trends chart, Active Lockouts Manager, and Critical Settings & Admin Guard.
* Added: Concurrent Session Limit and Idle Session Auto-Logout policy.
* Added: One-click WordPress Core File Diff & MD5-verified Repair, Persistence & Rogue Admin Auditor, Environment & File Permissions Health Audit, Free WPVulnerability & Abandoned/Closed Plugin Scanner, CSP Report-Only & Violation Collector, Webhook Alert Cooldown, Local Backup Manager, and Settings JSON Export/Import.
* Added: 4 new WordPress 6.9+ Abilities API endpoints, 9 new WP-CLI commands (`wp aria health|lockouts|unblock|persistence|temp-access|repair|settings|lockdown|plugin-health`), automated CLI test suite (`tests/run-tests.php`), full RTL admin CSS, `.pot` template, and Persian (`fa_IR`) translations.

= 1.4.0 =
* Changed: Requires WordPress 6.8 or newer and PHP 8.2 or newer. Tested on WordPress 7.1 with PHP 8.4 and PHP 8.5.
* Fixed: Cron schedule labels no longer load translations before `after_setup_theme` (WordPress 6.7+).
* Fixed: Malware, vulnerability, and digest schedules are registered on `init`.
* Fixed: Login URL filters accept the null path and scheme values WordPress passes on PHP 8.
* Fixed: AES-GCM encryption checks the cipher IV length before calling `random_bytes()`.
* Added: Read-only Abilities API score (`aria-security-suite/get-security-score`) on WordPress 6.9 and newer.
* Changed: Admin script uses the current `wp_enqueue_script()` footer argument.

= 1.3.0 =
* Added: Standalone local WAF (no API required), IP allow/block lists, custom rules, JS challenge.
* Added: TOTP authenticator 2FA with backup codes (independent of the Enterprise API).
* Added: WordPress.org checksum verification, malware quarantine, database heuristic scan.
* Added: Hardening switches — file editor, user enumeration, REST lock, application passwords, HSTS, Referrer-Policy.
* Added: Admin audit log, weekly email digest, local CSV/HTML export, encrypted local backup.
* Added: Session manager for all users, new-device login alerts, admin IP allowlist, password policy.
* Added: Geo allowlist mode, XML-RPC pingback-only, endpoint rate limits, WooCommerce checkout protection.
* Added: Honeypots for Gravity Forms, WPForms, Elementor, Fluent Forms, and WooCommerce.
* Added: Multisite network overview, WP-CLI (`wp aria`), optional virtual-patch pull from the API.
* Improved: Security score no longer requires an API connection for a high grade.
* Improved: Tested up to WordPress 7.0.

= 1.2.5 =
* Initial public release on WordPress.org Plugin Directory.
* Updated readme and documentation for repository guidelines.
* Tested up to WordPress 6.7.

= 1.2.4 =
* Updated: Tested up to WordPress 6.7.

= 1.2.3 =
* Fixed: Vulnerability scanner no longer phones home unless API is configured and the feature is explicitly opted in (off by default).
* Fixed: Removed writing `.htaccess` into `wp-includes` (WordPress.org policy).
* Fixed: Input sanitization for `$_SERVER` and admin proxy header settings.
* Fixed: Correct WordPress directory APIs (`WP_PLUGIN_DIR`, `get_theme_root()`, `wp_upload_dir()`).
* Added: `composer.json` included in plugin distribution package.
* Added: External services documentation in readme.
* Added: Dedicated honeypot login stylesheet (no inline CSS).
* Improved: API client refuses requests when credentials are not configured.
* Improved: Admin and front-end UI styles moved from inline markup to enqueued CSS files.

= 1.2.2 =
* Fixed: WordPress Plugin Check compliance — database queries now use safe table-name concatenation instead of interpolated placeholders.
* Fixed: Global variable prefixes in uninstall routine aligned with plugin naming conventions.
* Improved: Distribution packaging excludes development-only files.

= 1.2.1 =
* Maintenance and stability improvements.

= 1.2.0 =
* Added: Live Traffic Monitoring dashboard.
* Added: Security Score grading system.
* Added: Dashboard Widget and Admin Bar integration.
* Added: AJAX-based 3-step Onboarding Wizard.
* Added: Hide Login Page, Passwordless login, Session Management.
* Added: Heuristic Malware Scanner, Cloudflare integration, Geo-blocking.
* Added: PHP execution blocking in uploads, Contact Form 7 honeypot.
* Updated: Modern AJAX admin UI.

= 1.1.0 =
* Initial release of the Enterprise API Client.
* WAF offload, HMAC signing, Hash scanner, Remote Logging.

== Upgrade Notice ==

= 1.5.1 =
Security and stability update: stronger passkey checks, safer core repair and uploads, HTTPS geo lookups, and scheduler/cron fixes.

= 1.5.0 =
Major security hardening and feature update: Passkeys/WebAuthn, local TOTP QR codes, Emergency Lockdown Mode, Proof-of-Work challenge, Upload Scanner, Core Repair, Event Explorer, free CVE/abandoned plugin checks, RTL & Persian translations.

= 1.4.0 =
Requires WordPress 6.8+ and PHP 8.2+. Tested on WordPress 7.1. Sites on older PHP stay on 1.3.0.

= 1.3.0 =
Standalone security upgrade: local WAF, TOTP, hardening, audit log, and exports. Cloud features stay opt-in. Tested up to WordPress 7.0.

= 1.2.5 =
First WordPress.org release. All cloud and external service features remain opt-in by default.

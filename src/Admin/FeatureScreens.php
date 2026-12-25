<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Backup\LocalBackup;
use AriaSecuritySuite\Firewall\TrustedProxySync;
use AriaSecuritySuite\Hardening\EnvironmentAudit;
use AriaSecuritySuite\Headers\CspReports;
use AriaSecuritySuite\Integrity\Quarantine;
use AriaSecuritySuite\Reporting\EmailDigest;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

final class FeatureScreens
{
    public static function saveWaf(): void
    {
        Options::setLocalWafEnabled(! empty($_POST['ariasesu_local_waf']));
        Options::setWafMode(isset($_POST['ariasesu_waf_mode']) ? sanitize_key((string) wp_unslash($_POST['ariasesu_waf_mode'])) : 'block');
        Options::setWafChallengeEnabled(! empty($_POST['ariasesu_waf_challenge']));
        Options::setPowDifficulty(isset($_POST['ariasesu_pow_difficulty']) ? (int) $_POST['ariasesu_pow_difficulty'] : 3);
        Options::setUploadScannerEnabled(! empty($_POST['ariasesu_upload_scanner']));
        Options::setNotFoundMonitorEnabled(! empty($_POST['ariasesu_404_monitor']));
        Options::setNotFoundThreshold(isset($_POST['ariasesu_404_threshold']) ? (int) $_POST['ariasesu_404_threshold'] : 20);
        Options::setNotFoundBanMinutes(isset($_POST['ariasesu_404_ban_minutes']) ? (int) $_POST['ariasesu_404_ban_minutes'] : 60);
        Options::setBlockPhpUploadsEnabled(! empty($_POST['ariasesu_block_php_uploads']));
        $proxyCidrs = isset($_POST['ariasesu_trusted_proxy_cidrs']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_trusted_proxy_cidrs'])) : '';
        Options::setTrustedProxyCidrs(IpMatcher::parseList($proxyCidrs));
        Options::setSyncCloudflareIpsEnabled(! empty($_POST['ariasesu_sync_cf_ips']));
        Options::setCloudflareIntegrationEnabled(! empty($_POST['ariasesu_cf_integration']));
        Options::setCloudflareZoneId(isset($_POST['ariasesu_cf_zone_id']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_cf_zone_id'])) : '');
        $token = isset($_POST['ariasesu_cf_api_token']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_cf_api_token'])) : '';
        if ($token !== '') {
            Options::setCloudflareApiToken($token);
        }
        $mode = isset($_POST['ariasesu_geo_mode']) ? sanitize_key((string) wp_unslash($_POST['ariasesu_geo_mode'])) : 'off';
        Options::setGeoMode($mode);
        $countries = isset($_POST['ariasesu_geo_countries']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_geo_countries'])) : '';
        Options::setGeoCountries(array_filter(array_map('trim', explode(',', $countries))));
        $geoLogin = isset($_POST['ariasesu_geo_login_countries']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_geo_login_countries'])) : '';
        Options::setGeoLoginCountries(array_filter(array_map('trim', explode(',', $geoLogin))));
        $allow = isset($_POST['ariasesu_ip_allowlist']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_ip_allowlist'])) : '';
        $block = isset($_POST['ariasesu_ip_blocklist']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_ip_blocklist'])) : '';
        Options::setIpAllowlist(IpMatcher::parseList($allow));
        Options::setIpBlocklist(IpMatcher::parseList($block));
        $rulesRaw = isset($_POST['ariasesu_custom_waf_rules']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_custom_waf_rules'])) : '';
        Options::setCustomWafRules(self::parseRules($rulesRaw));
        Options::setVirtualPatchEnabled(! empty($_POST['ariasesu_virtual_patch']));
    }

    public static function saveIds(): void
    {
        Options::setHideLoginEnabled(! empty($_POST['ariasesu_hide_login']));
        Options::setHideLoginSlug(isset($_POST['ariasesu_hide_login_slug']) ? sanitize_title((string) wp_unslash($_POST['ariasesu_hide_login_slug'])) : Options::getHideLoginSlug());
        Options::setMagicLinkEnabled(! empty($_POST['ariasesu_magic_link']));
        Options::setPasskeysEnabled(! empty($_POST['ariasesu_passkeys']));
        $xml = isset($_POST['ariasesu_xmlrpc_mode']) ? sanitize_key((string) wp_unslash($_POST['ariasesu_xmlrpc_mode'])) : 'off';
        Options::setXmlrpcMode($xml);
        Options::setLoginAlertsEnabled(! empty($_POST['ariasesu_login_alerts']));
        Options::setEndpointRateLimitEnabled(! empty($_POST['ariasesu_endpoint_rate']));
        $adminIps = isset($_POST['ariasesu_admin_ip_allowlist']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_admin_ip_allowlist'])) : '';
        Options::setAdminIpAllowlist(IpMatcher::parseList($adminIps));
        $roles = isset($_POST['ariasesu_totp_roles']) && is_array($_POST['ariasesu_totp_roles'])
            ? array_map('sanitize_key', wp_unslash($_POST['ariasesu_totp_roles']))
            : [];
        Options::setTotpForceRoles($roles);
        Options::setPasswordPolicyEnabled(! empty($_POST['ariasesu_password_policy']));
        Options::setPasswordMinLength(isset($_POST['ariasesu_password_min']) ? (int) $_POST['ariasesu_password_min'] : 10);
        Options::setHibpEnabled(! empty($_POST['ariasesu_hibp']));
        Options::setMaxSessions(isset($_POST['ariasesu_max_sessions']) ? (int) $_POST['ariasesu_max_sessions'] : 0);
        Options::setIdleTimeoutMinutes(isset($_POST['ariasesu_idle_timeout_minutes']) ? (int) $_POST['ariasesu_idle_timeout_minutes'] : 0);
    }

    public static function saveHardening(): void
    {
        Options::setHardeningFileEditorEnabled(! empty($_POST['ariasesu_file_editor']));
        Options::setHardeningUserEnumEnabled(! empty($_POST['ariasesu_user_enum']));
        Options::setHardeningRestLockEnabled(! empty($_POST['ariasesu_rest_lock']));
        Options::setHardeningAppPasswordsDisabled(! empty($_POST['ariasesu_app_passwords']));
        Options::setHardeningForceSslEnabled(! empty($_POST['ariasesu_force_ssl']));
        Options::setHardeningSecureCookiesEnabled(! empty($_POST['ariasesu_secure_cookies']));
        Options::setHstsEnabled(! empty($_POST['ariasesu_hsts']));
        Options::setHstsMaxAge(isset($_POST['ariasesu_hsts_max']) ? (int) $_POST['ariasesu_hsts_max'] : 15552000);
        Options::setCspReportOnlyEnabled(! empty($_POST['ariasesu_csp_report_only']));
        Options::setReferrerPolicy(isset($_POST['ariasesu_referrer_policy']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_referrer_policy'])) : '');
        Options::setPermissionsPolicy(isset($_POST['ariasesu_permissions_policy']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_permissions_policy'])) : '');
        Options::setWooProtectionEnabled(! empty($_POST['ariasesu_woo_protection']));
    }

    public static function saveIntegrity(): void
    {
        Options::setChecksumEnabled(! empty($_POST['ariasesu_checksum']));
        Options::setAutoQuarantineEnabled(! empty($_POST['ariasesu_auto_quarantine']));
        Options::setFreeVulnScannerEnabled(! empty($_POST['ariasesu_free_vuln_scanner']));
    }

    public static function saveLogs(): void
    {
        Options::setAuditLogEnabled(! empty($_POST['ariasesu_audit_log']));
    }

    public static function saveNotify(): void
    {
        Options::setEmailDigestEnabled(! empty($_POST['ariasesu_email_digest']));
        Options::setAlertCooldown(isset($_POST['ariasesu_alert_cooldown']) ? (int) $_POST['ariasesu_alert_cooldown'] : 300);
        EmailDigest::syncSchedule();
    }

    public static function renderWafExtras(): void
    {
        AdminUi::cardOpen(__('Local WAF', 'aria-security-suite'), 'shield');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('Standalone rules', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_local_waf" value="1" ' . checked(Options::localWafEnabled(), true, false) . ' /> ';
        echo esc_html__('Inspect requests locally (SQLi, XSS, traversal, wrappers) without the API', 'aria-security-suite') . '</label></td></tr>';
        $wafMode = Options::getWafMode();
        echo '<tr><th>' . esc_html__('WAF Mode', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="radio" name="ariasesu_waf_mode" value="block" ' . checked($wafMode, 'block', false) . ' /> ' . esc_html__('Block / Challenge (Active Protection)', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_waf_mode" value="monitor" ' . checked($wafMode, 'monitor', false) . ' /> ' . esc_html__('Learning / Monitor-Only (Log matches without blocking)', 'aria-security-suite') . '</label>';
        echo '</td></tr>';
        echo '<tr><th>' . esc_html__('Proof-of-Work Challenge', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_waf_challenge" value="1" ' . checked(Options::wafChallengeEnabled(), true, false) . ' /> ';
        echo esc_html__('Show a SHA-256 browser Proof-of-Work check before a hard block', 'aria-security-suite') . '</label><br />';
        echo '<label>' . esc_html__('Difficulty (leading hex zeros, 2–5)', 'aria-security-suite') . ' <input type="number" name="ariasesu_pow_difficulty" min="2" max="5" value="' . esc_attr((string) Options::getPowDifficulty()) . '" /></label></td></tr>';
        echo '<tr><th>' . esc_html__('Upload Security Scanner', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_upload_scanner" value="1" ' . checked(Options::uploadScannerEnabled(), true, false) . ' /> ';
        echo esc_html__('Block double extensions, MIME spoofing, embedded PHP, and unsafe SVG/XML uploads', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('404 Scanner Auto-Ban', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_404_monitor" value="1" ' . checked(Options::notFoundMonitorEnabled(), true, false) . ' /> ';
        echo esc_html__('Temporarily ban IPs triggering excessive 404 probes', 'aria-security-suite') . '</label><br />';
        echo '<label>' . esc_html__('Threshold (5 min)', 'aria-security-suite') . ' <input type="number" name="ariasesu_404_threshold" min="5" max="200" value="' . esc_attr((string) Options::getNotFoundThreshold()) . '" /></label> ';
        echo '<label>' . esc_html__('Ban minutes', 'aria-security-suite') . ' <input type="number" name="ariasesu_404_ban_minutes" min="5" max="10080" value="' . esc_attr((string) Options::getNotFoundBanMinutes()) . '" /></label></td></tr>';
        echo '<tr><th>' . esc_html__('PHP in uploads', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_block_php_uploads" value="1" ' . checked(Options::blockPhpUploadsEnabled(), true, false) . ' /> ';
        echo esc_html__('Block PHP execution in the uploads directory', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Trusted Proxy CIDRs', 'aria-security-suite') . '</th><td>';
        echo '<textarea name="ariasesu_trusted_proxy_cidrs" rows="3" class="large-text code">' . esc_textarea(implode("\n", Options::getTrustedProxyCidrs())) . '</textarea>';
        echo '<p class="description">' . esc_html__('When set, forwarded IP headers are trusted ONLY when REMOTE_ADDR matches these CIDRs.', 'aria-security-suite') . '</p>';
        echo '<label><input type="checkbox" name="ariasesu_sync_cf_ips" value="1" ' . checked(Options::syncCloudflareIpsEnabled(), true, false) . ' /> ';
        echo esc_html__('Sync official Cloudflare IPv4/IPv6 ranges automatically', 'aria-security-suite') . '</label> ';
        echo '<button type="button" class="button" id="ariasesu-sync-cf-ips">' . esc_html__('Sync Cloudflare IPs now', 'aria-security-suite') . '</button> ';
        $cfCount = count(TrustedProxySync::getCloudflareCidrs());
        echo '<span id="ariasesu-sync-cf-result" class="description">' . esc_html(sprintf(__('Cached ranges: %d', 'aria-security-suite'), $cfCount)) . '</span></td></tr>';
        echo '<tr><th>' . esc_html__('Custom rules', 'aria-security-suite') . '</th><td>';
        echo '<textarea name="ariasesu_custom_waf_rules" rows="5" class="large-text code">' . esc_textarea(self::rulesToText(Options::getCustomWafRules())) . '</textarea>';
        echo '<p class="description">' . esc_html__('One per line: type|value|action — type is path_contains, query_contains, or ua_contains. Action is block or challenge.', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th>' . esc_html__('Virtual patches', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_virtual_patch" value="1" ' . checked(Options::virtualPatchEnabled(), true, false) . ' /> ';
        echo esc_html__('Pull extra block rules from the Enterprise API when connected', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('IP lists', 'aria-security-suite'), 'admin-site');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('Allowlist', 'aria-security-suite') . '</th><td>';
        echo '<textarea name="ariasesu_ip_allowlist" rows="4" class="large-text code">' . esc_textarea(implode("\n", Options::getIpAllowlist())) . '</textarea>';
        echo '<p class="description">' . esc_html__('IP or CIDR, one per line. These addresses skip WAF, geo, and rate limits.', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th>' . esc_html__('Blocklist', 'aria-security-suite') . '</th><td>';
        echo '<textarea name="ariasesu_ip_blocklist" rows="4" class="large-text code">' . esc_textarea(implode("\n", Options::getIpBlocklist())) . '</textarea></td></tr>';
        echo '</table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Geo-blocking', 'aria-security-suite'), 'location');
        $mode = Options::getGeoMode();
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('Mode', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="radio" name="ariasesu_geo_mode" value="off" ' . checked($mode, 'off', false) . ' /> ' . esc_html__('Off', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_geo_mode" value="block" ' . checked($mode, 'block', false) . ' /> ' . esc_html__('Block listed countries', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_geo_mode" value="allow" ' . checked($mode, 'allow', false) . ' /> ' . esc_html__('Allow only listed countries', 'aria-security-suite') . '</label>';
        echo '</td></tr>';
        echo '<tr><th>' . esc_html__('Country codes', 'aria-security-suite') . '</th><td>';
        echo '<input type="text" name="ariasesu_geo_countries" class="regular-text" value="' . esc_attr(implode(',', Options::getGeoCountries())) . '" />';
        echo '<p class="description">' . esc_html__('ISO codes, comma-separated (e.g. IR,DE,US). Uses CF-IPCountry, then GeoIP, then country.is.', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th>' . esc_html__('Geo-Login Allowed Countries', 'aria-security-suite') . '</th><td>';
        echo '<input type="text" name="ariasesu_geo_login_countries" class="regular-text" value="' . esc_attr(implode(',', Options::getGeoLoginCountries())) . '" placeholder="e.g. IR,DE" />';
        echo '<p class="description">' . esc_html__('Optional: restrict wp-login.php only to these countries while keeping the public site open worldwide.', 'aria-security-suite') . '</p></td></tr>';
        echo '</table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Cloudflare', 'aria-security-suite'), 'cloud');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('Push bans to Cloudflare', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_cf_integration" value="1" ' . checked(Options::cloudflareIntegrationEnabled(), true, false) . ' /> ';
        echo esc_html__('Create edge firewall rules when an IP is banned', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>Zone ID</th><td><input type="text" name="ariasesu_cf_zone_id" class="regular-text" value="' . esc_attr(Options::getCloudflareZoneId()) . '" /></td></tr>';
        echo '<tr><th>API token</th><td><input type="password" name="ariasesu_cf_api_token" class="regular-text" value="" placeholder="' . esc_attr__('Empty = unchanged', 'aria-security-suite') . '" autocomplete="new-password" /></td></tr>';
        echo '</table>';
        AdminUi::cardClose();
    }

    public static function renderIdsExtras(): void
    {
        AdminUi::cardOpen(__('Login URL & magic link', 'aria-security-suite'), 'hidden');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('Hide wp-login.php', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_hide_login" value="1" ' . checked(Options::hideLoginEnabled(), true, false) . ' /> ';
        echo esc_html__('Use a custom login slug', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Login slug', 'aria-security-suite') . '</th><td>';
        echo '<input type="text" name="ariasesu_hide_login_slug" class="regular-text" value="' . esc_attr(Options::getHideLoginSlug()) . '" />';
        echo '<p class="description">' . esc_html(home_url('/' . Options::getHideLoginSlug() . '/')) . '</p></td></tr>';
        echo '<tr><th>' . esc_html__('Magic link', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_magic_link" value="1" ' . checked(Options::magicLinkEnabled(), true, false) . ' /> ';
        echo esc_html__('Allow passwordless email login', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Passkeys (WebAuthn)', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_passkeys" value="1" ' . checked(Options::passkeysEnabled(), true, false) . ' /> ';
        echo esc_html__('Allow passwordless login via Passkeys / Touch ID / hardware security keys (register in Users → Profile)', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Active Lockouts & Temporary Bans', 'aria-security-suite'), 'dismiss');
        echo '<p><button type="button" class="button" id="ariasesu-lockouts-refresh">' . esc_html__('Load active lockouts', 'aria-security-suite') . '</button></p>';
        echo '<table class="widefat striped" id="ariasesu-lockouts-table"><thead><tr>';
        echo '<th>' . esc_html__('IP / Bucket', 'aria-security-suite') . '</th><th>' . esc_html__('Reason / Hits', 'aria-security-suite') . '</th><th>' . esc_html__('Expires', 'aria-security-suite') . '</th><th>' . esc_html__('Actions', 'aria-security-suite') . '</th>';
        echo '</tr></thead><tbody><tr><td colspan="4">' . esc_html__('Click load to inspect active lockouts.', 'aria-security-suite') . '</td></tr></tbody></table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Temporary Support Access', 'aria-security-suite'), 'admin-users');
        echo '<p class="description">' . esc_html__('Generate a time-limited login link with a dedicated temporary user that automatically expires and deletes itself.', 'aria-security-suite') . '</p>';
        echo '<p>';
        echo '<select id="ariasesu-temp-role"><option value="administrator">' . esc_html__('Administrator', 'aria-security-suite') . '</option><option value="editor" selected>' . esc_html__('Editor', 'aria-security-suite') . '</option><option value="author">' . esc_html__('Author', 'aria-security-suite') . '</option></select> ';
        echo '<input type="number" id="ariasesu-temp-hours" min="1" max="168" value="24" style="width:75px;" /> ' . esc_html__('hours', 'aria-security-suite') . ' ';
        echo '<input type="text" id="ariasesu-temp-note" placeholder="' . esc_attr__('Note (e.g. Support ticket #123)', 'aria-security-suite') . '" /> ';
        echo '<button type="button" class="button button-primary" id="ariasesu-temp-create">' . esc_html__('Create temporary link', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="ariasesu-temp-refresh">' . esc_html__('Refresh list', 'aria-security-suite') . '</button>';
        echo '</p>';
        echo '<div id="ariasesu-temp-created"></div>';
        echo '<table class="widefat striped" id="ariasesu-temp-table"><thead><tr>';
        echo '<th>' . esc_html__('Account', 'aria-security-suite') . '</th><th>' . esc_html__('Role', 'aria-security-suite') . '</th><th>' . esc_html__('Note', 'aria-security-suite') . '</th><th>' . esc_html__('Expires', 'aria-security-suite') . '</th><th>' . esc_html__('Uses', 'aria-security-suite') . '</th><th></th>';
        echo '</tr></thead><tbody><tr><td colspan="6">' . esc_html__('Click Refresh list to view active temporary accounts.', 'aria-security-suite') . '</td></tr></tbody></table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('XML-RPC, alerts & 2FA policy', 'aria-security-suite'), 'lock');
        $xml = Options::getXmlrpcMode();
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>XML-RPC</th><td>';
        echo '<label><input type="radio" name="ariasesu_xmlrpc_mode" value="off" ' . checked($xml, 'off', false) . ' /> ' . esc_html__('Enabled', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_xmlrpc_mode" value="pingback" ' . checked($xml, 'pingback', false) . ' /> ' . esc_html__('Pingback only', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_xmlrpc_mode" value="disabled" ' . checked($xml, 'disabled', false) . ' /> ' . esc_html__('Fully disabled', 'aria-security-suite') . '</label>';
        echo '</td></tr>';
        echo '<tr><th>' . esc_html__('New-device alerts', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_login_alerts" value="1" ' . checked(Options::loginAlertsEnabled(), true, false) . ' /> ';
        echo esc_html__('Email the user when a new device signs in', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Endpoint rate limits', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_endpoint_rate" value="1" ' . checked(Options::endpointRateLimitEnabled(), true, false) . ' /> ';
        echo esc_html__('Limit REST, comments, password reset, and XML-RPC', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Admin IP allowlist', 'aria-security-suite') . '</th><td>';
        echo '<textarea name="ariasesu_admin_ip_allowlist" rows="3" class="large-text code">' . esc_textarea(implode("\n", Options::getAdminIpAllowlist())) . '</textarea>';
        echo '<p class="description">' . esc_html__('If not empty, administrators may sign in only from these IPs.', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th>' . esc_html__('Force TOTP for roles', 'aria-security-suite') . '</th><td>';
        $forced = Options::getTotpForceRoles();
        foreach (wp_roles()->get_names() as $key => $label) {
            echo '<label><input type="checkbox" name="ariasesu_totp_roles[]" value="' . esc_attr($key) . '" ' . checked(in_array($key, $forced, true), true, false) . ' /> ' . esc_html($label) . '</label><br />';
        }
        echo '</td></tr>';
        echo '<tr><th>' . esc_html__('Password policy', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_password_policy" value="1" ' . checked(Options::passwordPolicyEnabled(), true, false) . ' /> ';
        echo esc_html__('Enforce minimum length and letters+numbers', 'aria-security-suite') . '</label><br />';
        echo '<label>' . esc_html__('Minimum length', 'aria-security-suite') . ' <input type="number" name="ariasesu_password_min" min="8" max="128" value="' . esc_attr((string) Options::getPasswordMinLength()) . '" /></label><br />';
        echo '<label><input type="checkbox" name="ariasesu_hibp" value="1" ' . checked(Options::hibpEnabled(), true, false) . ' /> ';
        echo esc_html__('Reject passwords found in Have I Been Pwned (opt-in, k-anonymity API)', 'aria-security-suite') . '</label>';
        echo '</td></tr>';
        echo '<tr><th>' . esc_html__('Session Limits & Idle Timeout', 'aria-security-suite') . '</th><td>';
        echo '<label>' . esc_html__('Max concurrent sessions per user (0 = unlimited)', 'aria-security-suite') . ' <input type="number" name="ariasesu_max_sessions" min="0" max="20" value="' . esc_attr((string) Options::getMaxSessions()) . '" /></label><br />';
        echo '<label>' . esc_html__('Idle auto-logout timeout in minutes (0 = off, min 5)', 'aria-security-suite') . ' <input type="number" name="ariasesu_idle_timeout_minutes" min="0" max="1440" value="' . esc_attr((string) Options::getIdleTimeoutMinutes()) . '" /></label>';
        echo '</td></tr>';
        echo '</table>';
        AdminUi::cardClose();
    }

    public static function renderHardeningExtras(): void
    {
        AdminUi::cardOpen(__('WordPress hardening', 'aria-security-suite'), 'admin-network');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('File editor', 'aria-security-suite') . '</th><td><label><input type="checkbox" name="ariasesu_file_editor" value="1" ' . checked(Options::hardeningFileEditorEnabled(), true, false) . ' /> ' . esc_html__('Disable theme/plugin file editing', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('User enumeration', 'aria-security-suite') . '</th><td><label><input type="checkbox" name="ariasesu_user_enum" value="1" ' . checked(Options::hardeningUserEnumEnabled(), true, false) . ' /> ' . esc_html__('Block ?author=1 and /wp/v2/users for guests', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('REST API', 'aria-security-suite') . '</th><td><label><input type="checkbox" name="ariasesu_rest_lock" value="1" ' . checked(Options::hardeningRestLockEnabled(), true, false) . ' /> ' . esc_html__('Require login for most REST routes', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Application passwords', 'aria-security-suite') . '</th><td><label><input type="checkbox" name="ariasesu_app_passwords" value="1" ' . checked(Options::hardeningAppPasswordsDisabled(), true, false) . ' /> ' . esc_html__('Disable application passwords', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>HTTPS</th><td><label><input type="checkbox" name="ariasesu_force_ssl" value="1" ' . checked(Options::hardeningForceSslEnabled(), true, false) . ' /> FORCE_SSL_ADMIN</label><br />';
        echo '<label><input type="checkbox" name="ariasesu_secure_cookies" value="1" ' . checked(Options::hardeningSecureCookiesEnabled(), true, false) . ' /> ' . esc_html__('Secure auth cookies', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>HSTS</th><td><label><input type="checkbox" name="ariasesu_hsts" value="1" ' . checked(Options::hstsEnabled(), true, false) . ' /> ' . esc_html__('Send Strict-Transport-Security on HTTPS', 'aria-security-suite') . '</label><br />';
        echo '<input type="number" name="ariasesu_hsts_max" value="' . esc_attr((string) Options::getHstsMaxAge()) . '" /> max-age</td></tr>';
        echo '<tr><th>' . esc_html__('CSP Report-Only Mode', 'aria-security-suite') . '</th><td><label><input type="checkbox" name="ariasesu_csp_report_only" value="1" ' . checked(Options::cspReportOnlyEnabled(), true, false) . ' /> ' . esc_html__('Send Content-Security-Policy-Report-Only and collect violations locally', 'aria-security-suite') . '</label>';
        echo '<p class="description">' . esc_html__('Collector endpoint:', 'aria-security-suite') . ' <code>' . esc_html(CspReports::endpointUrl()) . '</code></p></td></tr>';
        echo '<tr><th>Referrer-Policy</th><td><input type="text" name="ariasesu_referrer_policy" class="regular-text" value="' . esc_attr(Options::getReferrerPolicy()) . '" /></td></tr>';
        echo '<tr><th>Permissions-Policy</th><td><input type="text" name="ariasesu_permissions_policy" class="large-text" value="' . esc_attr(Options::getPermissionsPolicy()) . '" /></td></tr>';
        echo '<tr><th>WooCommerce</th><td><label><input type="checkbox" name="ariasesu_woo_protection" value="1" ' . checked(Options::wooProtectionEnabled(), true, false) . ' /> ' . esc_html__('Rate-limit checkout and coupons', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('CSP Violation Reports', 'aria-security-suite'), 'warning');
        $violations = CspReports::all();
        echo '<p><button type="button" class="button" id="ariasesu-csp-refresh">' . esc_html__('Refresh reports', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="ariasesu-csp-clear">' . esc_html__('Clear reports', 'aria-security-suite') . '</button> ';
        echo '<span class="description">' . esc_html(sprintf(__('Stored violations: %d', 'aria-security-suite'), count($violations))) . '</span></p>';
        echo '<table class="widefat striped" id="ariasesu-csp-table"><thead><tr><th>' . esc_html__('Time', 'aria-security-suite') . '</th><th>' . esc_html__('Directive', 'aria-security-suite') . '</th><th>' . esc_html__('Blocked URI', 'aria-security-suite') . '</th><th>' . esc_html__('Page', 'aria-security-suite') . '</th></tr></thead><tbody>';
        if ($violations === []) {
            echo '<tr><td colspan="4">' . esc_html__('No CSP violations recorded.', 'aria-security-suite') . '</td></tr>';
        } else {
            foreach (array_reverse(array_slice($violations, -25)) as $v) {
                echo '<tr><td>' . esc_html(wp_date('Y-m-d H:i', (int) ($v['ts'] ?? 0))) . '</td><td><code>' . esc_html((string) ($v['directive'] ?? '')) . '</code></td><td><code>' . esc_html((string) ($v['blocked_uri'] ?? '')) . '</code></td><td>' . esc_html((string) ($v['document_uri'] ?? '')) . '</td></tr>';
            }
        }
        echo '</tbody></table>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Environment & File Permissions Audit', 'aria-security-suite'), 'heart');
        echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Check', 'aria-security-suite') . '</th><th>' . esc_html__('Status', 'aria-security-suite') . '</th><th>' . esc_html__('Details', 'aria-security-suite') . '</th></tr></thead><tbody>';
        foreach (EnvironmentAudit::run() as $check) {
            $badge = $check['status'] === 'ok'
                ? AdminUi::badgeOk(__('OK', 'aria-security-suite'))
                : ($check['status'] === 'warn' ? AdminUi::badgeWarn(__('Warning', 'aria-security-suite')) : AdminUi::badgeNeutral(__('Info', 'aria-security-suite')));
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
            echo '<tr><td><strong>' . esc_html($check['label']) . '</strong></td><td>' . $badge . '</td><td>' . esc_html($check['detail']) . '</td></tr>';
        }
        echo '</tbody></table>';
        AdminUi::cardClose();
    }

    public static function renderIntegrityExtras(): void
    {
        AdminUi::cardOpen(__('Checksums & quarantine', 'aria-security-suite'), 'yes');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('WordPress.org checksums', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_checksum" value="1" ' . checked(Options::checksumEnabled(), true, false) . ' /> ';
        echo esc_html__('Compare core and wp.org plugin files with official checksums', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('Auto-quarantine', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_auto_quarantine" value="1" ' . checked(Options::autoQuarantineEnabled(), true, false) . ' /> ';
        echo esc_html__('Move heuristic matches out of the web root', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        echo '<p><button type="button" class="button" id="ariasesu-scan-now">' . esc_html__('Scan now', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="ariasesu-checksum-now">' . esc_html__('Verify checksums now', 'aria-security-suite') . '</button></p>';
        echo '<div id="ariasesu-scan-result"></div>';
        $mismatches = get_option('ariasesu_checksum_mismatches', []);
        if (is_array($mismatches) && $mismatches !== []) {
            echo '<h3>' . esc_html__('Checksum mismatches', 'aria-security-suite') . '</h3><ul>';
            foreach (array_slice($mismatches, 0, 30) as $row) {
                $path = (string) ($row['path'] ?? '');
                $comp = (string) ($row['component'] ?? '');
                echo '<li><code>' . esc_html($path) . '</code>';
                if ($comp === 'core' && $path !== '') {
                    echo ' <button type="button" class="button-link ariasesu-core-diff" data-path="' . esc_attr($path) . '">' . esc_html__('View diff', 'aria-security-suite') . '</button>';
                    echo ' | <button type="button" class="button-link ariasesu-core-repair" data-path="' . esc_attr($path) . '">' . esc_html__('Repair from WordPress.org', 'aria-security-suite') . '</button>';
                }
                echo '</li>';
            }
            echo '</ul><pre id="ariasesu-diff-viewer" class="ariasesu-report-pre" style="display:none;"></pre>';
        }
        $infected = get_option('ariasesu_infected_files', []);
        if (is_array($infected) && $infected !== []) {
            echo '<h3>' . esc_html__('Suspicious files', 'aria-security-suite') . '</h3><ul>';
            foreach ($infected as $file) {
                echo '<li><code>' . esc_html((string) $file) . '</code></li>';
            }
            echo '</ul>';
        }
        $dbHits = get_option('ariasesu_db_infections', []);
        if (is_array($dbHits) && $dbHits !== []) {
            echo '<h3>' . esc_html__('Suspicious database records', 'aria-security-suite') . '</h3><ul>';
            foreach ($dbHits as $hit) {
                if (is_array($hit)) {
                    echo '<li><code>' . esc_html((string) ($hit['type'] ?? 'record') . ' #' . (int) ($hit['id'] ?? 0)) . '</code></li>';
                }
            }
            echo '</ul>';
        }
        $cloudVulns = get_option('ariasesu_vulnerable_plugins', []);
        if (is_array($cloudVulns) && $cloudVulns !== []) {
            echo '<h3>' . esc_html__('Cloud API vulnerable plugins', 'aria-security-suite') . '</h3><ul>';
            foreach ($cloudVulns as $v) {
                $label = is_array($v)
                    ? ((string) ($v['slug'] ?? $v['name'] ?? 'plugin') . (! empty($v['version']) ? ' ' . (string) $v['version'] : ''))
                    : (string) $v;
                echo '<li><code>' . esc_html($label) . '</code></li>';
            }
            echo '</ul>';
        }
        $q = Quarantine::all();
        if ($q !== []) {
            echo '<h3>' . esc_html__('Quarantine', 'aria-security-suite') . '</h3><ul>';
            foreach ($q as $id => $row) {
                echo '<li><code>' . esc_html((string) ($row['original'] ?? '')) . '</code> ';
                echo '<button type="button" class="button-link ariasesu-restore-q" data-id="' . esc_attr((string) $id) . '">' . esc_html__('Restore', 'aria-security-suite') . '</button></li>';
            }
            echo '</ul>';
        }
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Persistence & Rogue Admin Auditor', 'aria-security-suite'), 'visibility');
        echo '<p class="description">' . esc_html__('Monitors administrator accounts, MU-plugins, Drop-ins, and WP-Cron hooks against your trusted baseline.', 'aria-security-suite') . '</p>';
        echo '<p><button type="button" class="button" id="ariasesu-persistence-run">' . esc_html__('Run persistence audit', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="ariasesu-persistence-accept">' . esc_html__('Accept current baseline', 'aria-security-suite') . '</button></p>';
        echo '<div id="ariasesu-persistence-result"></div>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Free Vulnerability & Abandoned Plugin Scanner', 'aria-security-suite'), 'shield-alt');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('WPVulnerability & WP.org Check', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_free_vuln_scanner" value="1" ' . checked(Options::freeVulnScannerEnabled(), true, false) . ' /> ';
        echo esc_html__('Check installed plugins daily against WPVulnerability API and WordPress.org (opt-in, no API key required)', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        echo '<p><button type="button" class="button" id="ariasesu-plugin-health-now">' . esc_html__('Run plugin health scan now', 'aria-security-suite') . '</button></p>';
        echo '<div id="ariasesu-plugin-health-result">';
        $ph = get_option('ariasesu_plugin_health_report', []);
        if (is_array($ph) && ! empty($ph['checked_at'])) {
            echo '<p class="description">' . esc_html(sprintf(
                'Last scan: %s — Checked: %d | Vulnerable: %d | Closed: %d | Abandoned (>2y): %d',
                wp_date('Y-m-d H:i', (int) $ph['checked_at']),
                (int) ($ph['total_plugins'] ?? 0),
                count((array) ($ph['vulnerable'] ?? [])),
                count((array) ($ph['closed'] ?? [])),
                count((array) ($ph['abandoned'] ?? []))
            )) . '</p>';
        }
        echo '</div>';
        AdminUi::cardClose();
    }

    public static function renderLogsExtras(): void
    {
        echo '<tr><th>' . esc_html__('Admin audit log', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_audit_log" value="1" ' . checked(Options::auditLogEnabled(), true, false) . ' /> ';
        echo esc_html__('Record plugin, user, and Aria setting changes', 'aria-security-suite') . '</label></td></tr>';
    }

    public static function renderNotifyExtras(): void
    {
        echo '<tr><th>' . esc_html__('Alert Cooldown (seconds)', 'aria-security-suite') . '</th><td>';
        echo '<input type="number" name="ariasesu_alert_cooldown" min="0" max="86400" value="' . esc_attr((string) Options::getAlertCooldown()) . '" />';
        echo '<p class="description">' . esc_html__('Suppress duplicate high-severity webhook alerts for this window (0 = no throttling).', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th>' . esc_html__('Weekly email digest', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_email_digest" value="1" ' . checked(Options::emailDigestEnabled(), true, false) . ' /> ';
        echo esc_html__('Send a weekly summary to the site admin email', 'aria-security-suite') . '</label></td></tr>';
    }

    public static function renderSessions(): void
    {
        AdminUi::cardOpen(__('Active sessions', 'aria-security-suite'), 'groups');
        echo '<p><button type="button" class="button button-primary" id="ariasesu-sessions-refresh">' . esc_html__('Load all sessions', 'aria-security-suite') . '</button></p>';
        echo '<table class="widefat striped" id="ariasesu-sessions-table"><thead><tr>';
        echo '<th>' . esc_html__('User', 'aria-security-suite') . '</th><th>IP</th><th>' . esc_html__('Browser', 'aria-security-suite') . '</th><th>' . esc_html__('Started', 'aria-security-suite') . '</th><th></th>';
        echo '</tr></thead><tbody><tr><td colspan="5">' . esc_html__('Click load to fetch sessions.', 'aria-security-suite') . '</td></tr></tbody></table>';
        AdminUi::cardClose();
    }

    public static function renderTools(): void
    {
        AdminUi::cardOpen(__('Exports & local backup', 'aria-security-suite'), 'download');
        echo '<p><button type="button" class="button" id="ariasesu-export-csv">' . esc_html__('Download events CSV', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="ariasesu-export-html">' . esc_html__('Open local HTML report', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="ariasesu-local-backup">' . esc_html__('Create encrypted local backup', 'aria-security-suite') . '</button></p>';
        echo '<div id="ariasesu-tools-result"></div>';
        $backups = LocalBackup::listDetailed();
        echo '<h3>' . esc_html__('Local encrypted backups', 'aria-security-suite') . '</h3>';
        echo '<table class="widefat striped" id="ariasesu-backups-table"><thead><tr><th>' . esc_html__('File', 'aria-security-suite') . '</th><th>' . esc_html__('Size', 'aria-security-suite') . '</th><th>' . esc_html__('Created', 'aria-security-suite') . '</th><th></th></tr></thead><tbody>';
        if ($backups === []) {
            echo '<tr><td colspan="4">' . esc_html__('No local backups yet.', 'aria-security-suite') . '</td></tr>';
        } else {
            foreach ($backups as $b) {
                echo '<tr><td><code>' . esc_html($b['name']) . '</code></td><td>' . esc_html(size_format($b['size'])) . '</td><td>' . esc_html(wp_date('Y-m-d H:i', $b['created_at'])) . '</td>';
                echo '<td><button type="button" class="button-link ariasesu-delete-backup" data-name="' . esc_attr($b['name']) . '">' . esc_html__('Delete', 'aria-security-suite') . '</button></td></tr>';
            }
        }
        echo '</tbody></table>';
        echo '<p class="description">' . esc_html__('WP-CLI: wp aria score | scan | checksums | ban add <ip> | export', 'aria-security-suite') . '</p>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Settings Export / Import (JSON)', 'aria-security-suite'), 'migrate');
        echo '<p><button type="button" class="button" id="ariasesu-settings-export">' . esc_html__('Export settings JSON', 'aria-security-suite') . '</button></p>';
        echo '<p><textarea id="ariasesu-settings-import-json" rows="6" class="large-text code" placeholder="' . esc_attr__('Paste exported Aria settings JSON here to import (credentials & secrets are never exported)...', 'aria-security-suite') . '"></textarea></p>';
        echo '<p><button type="button" class="button button-primary" id="ariasesu-settings-import">' . esc_html__('Import settings JSON', 'aria-security-suite') . '</button> <span id="ariasesu-settings-import-result"></span></p>';
        AdminUi::cardClose();
    }

    /**
     * @param list<array<string, string>> $rules
     */
    private static function rulesToText(array $rules): string
    {
        $lines = [];
        foreach ($rules as $rule) {
            $lines[] = implode('|', [
                $rule['type'] ?? 'path_contains',
                $rule['value'] ?? '',
                $rule['action'] ?? 'block',
            ]);
        }

        return implode("\n", $lines);
    }

    /**
     * @return list<array<string, string>>
     */
    private static function parseRules(string $raw): array
    {
        $out = [];
        foreach (preg_split('/\r\n|\r|\n/', $raw) ?: [] as $i => $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $parts = array_map('trim', explode('|', $line));
            $type = sanitize_key($parts[0] ?? '');
            $value = sanitize_text_field($parts[1] ?? '');
            $action = ($parts[2] ?? 'block') === 'challenge' ? 'challenge' : 'block';
            if ($value === '' || ! in_array($type, ['path_contains', 'query_contains', 'ua_contains'], true)) {
                continue;
            }
            $out[] = [
                'id' => 'custom-' . ($i + 1),
                'type' => $type,
                'value' => $value,
                'action' => $action,
            ];
        }

        return $out;
    }
}

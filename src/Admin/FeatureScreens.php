<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Integrity\Quarantine;
use AriaSecuritySuite\Reporting\EmailDigest;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

final class FeatureScreens
{
    public static function saveWaf(): void
    {
        Options::setLocalWafEnabled(! empty($_POST['ariasesu_local_waf']));
        Options::setWafChallengeEnabled(! empty($_POST['ariasesu_waf_challenge']));
        Options::setBlockPhpUploadsEnabled(! empty($_POST['ariasesu_block_php_uploads']));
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
        Options::setReferrerPolicy(isset($_POST['ariasesu_referrer_policy']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_referrer_policy'])) : '');
        Options::setPermissionsPolicy(isset($_POST['ariasesu_permissions_policy']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_permissions_policy'])) : '');
        Options::setWooProtectionEnabled(! empty($_POST['ariasesu_woo_protection']));
    }

    public static function saveIntegrity(): void
    {
        Options::setChecksumEnabled(! empty($_POST['ariasesu_checksum']));
        Options::setAutoQuarantineEnabled(! empty($_POST['ariasesu_auto_quarantine']));
    }

    public static function saveLogs(): void
    {
        Options::setAuditLogEnabled(! empty($_POST['ariasesu_audit_log']));
    }

    public static function saveNotify(): void
    {
        Options::setEmailDigestEnabled(! empty($_POST['ariasesu_email_digest']));
        EmailDigest::syncSchedule();
    }

    public static function renderWafExtras(): void
    {
        AdminUi::cardOpen(__('Local WAF', 'aria-security-suite'), 'shield');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th>' . esc_html__('Standalone rules', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_local_waf" value="1" ' . checked(Options::localWafEnabled(), true, false) . ' /> ';
        echo esc_html__('Inspect requests locally (SQLi, XSS, traversal, wrappers) without the API', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('JS challenge', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_waf_challenge" value="1" ' . checked(Options::wafChallengeEnabled(), true, false) . ' /> ';
        echo esc_html__('Show a browser check instead of an immediate hard block when a rule uses challenge', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th>' . esc_html__('PHP in uploads', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_block_php_uploads" value="1" ' . checked(Options::blockPhpUploadsEnabled(), true, false) . ' /> ';
        echo esc_html__('Block PHP execution in the uploads directory', 'aria-security-suite') . '</label></td></tr>';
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
        echo '<p class="description">' . esc_html__('ISO codes, comma-separated (e.g. IR,DE,US). Uses CF-IPCountry, then GeoIP, then ip-api.com.', 'aria-security-suite') . '</p></td></tr>';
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
        echo '</table>';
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
        echo '<tr><th>Referrer-Policy</th><td><input type="text" name="ariasesu_referrer_policy" class="regular-text" value="' . esc_attr(Options::getReferrerPolicy()) . '" /></td></tr>';
        echo '<tr><th>Permissions-Policy</th><td><input type="text" name="ariasesu_permissions_policy" class="large-text" value="' . esc_attr(Options::getPermissionsPolicy()) . '" /></td></tr>';
        echo '<tr><th>WooCommerce</th><td><label><input type="checkbox" name="ariasesu_woo_protection" value="1" ' . checked(Options::wooProtectionEnabled(), true, false) . ' /> ' . esc_html__('Rate-limit checkout and coupons', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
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
                echo '<li><code>' . esc_html((string) ($row['path'] ?? '')) . '</code></li>';
            }
            echo '</ul>';
        }
        $infected = get_option('ariasesu_infected_files', []);
        if (is_array($infected) && $infected !== []) {
            echo '<h3>' . esc_html__('Suspicious files', 'aria-security-suite') . '</h3><ul>';
            foreach ($infected as $file) {
                echo '<li><code>' . esc_html((string) $file) . '</code></li>';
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
    }

    public static function renderLogsExtras(): void
    {
        echo '<tr><th>' . esc_html__('Admin audit log', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_audit_log" value="1" ' . checked(Options::auditLogEnabled(), true, false) . ' /> ';
        echo esc_html__('Record plugin, user, and Aria setting changes', 'aria-security-suite') . '</label></td></tr>';
    }

    public static function renderNotifyExtras(): void
    {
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
        echo '<p class="description">' . esc_html__('WP-CLI: wp aria score | scan | checksums | ban add <ip> | export', 'aria-security-suite') . '</p>';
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

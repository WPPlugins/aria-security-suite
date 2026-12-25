<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Settings;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Crypto\Vault;

/**
 * Encrypted credential storage and plugin settings.
 */
final class Options
{
    private const CRED_OPTION = 'ariasesu_credentials_enc';

    /** @var array{site_id: string, api_key: string, site_secret: string, api_base: string}|null */
    private static ?array $credCache = null;

  /** Placeholder shown in admin UI only — never used for outbound requests. */
    public const DEFAULT_API_BASE = 'https://api.example.com';

    /**
     * @return array{site_id: string, api_key: string, site_secret: string, api_base: string}
     */
    public static function getCredentials(): array
    {
        if (self::$credCache !== null) {
            return self::$credCache;
        }
        $raw = get_option(self::CRED_OPTION, '');
        if (! is_string($raw) || $raw === '') {
            return self::$credCache = self::emptyCreds();
        }
        try {
            $json = Vault::decrypt($raw);
            $data = json_decode($json, true);
            if (! is_array($data)) {
                return self::$credCache = self::emptyCreds();
            }

            return self::$credCache = [
                'site_id' => (string) ($data['site_id'] ?? ''),
                'api_key' => (string) ($data['api_key'] ?? ''),
                'site_secret' => (string) ($data['site_secret'] ?? ''),
                'api_base' => (string) ($data['api_base'] ?? ''),
            ];
        } catch (\Throwable $e) {
            return self::$credCache = self::emptyCreds();
        }
    }

    /**
     * @param array{site_id?: string, api_key?: string, site_secret?: string, api_base?: string} $parts
     */
    public static function saveCredentials(array $parts): void
    {
        $current = self::getCredentials();
        $merged = array_merge($current, $parts);
        $json = wp_json_encode($merged);
        if ($json === false) {
            return;
        }
        update_option(self::CRED_OPTION, Vault::encrypt($json), false);
        self::$credCache = [
            'site_id' => (string) ($merged['site_id'] ?? ''),
            'api_key' => (string) ($merged['api_key'] ?? ''),
            'site_secret' => (string) ($merged['site_secret'] ?? ''),
            'api_base' => (string) ($merged['api_base'] ?? ''),
        ];
    }

    public static function getSiteId(): string
    {
        return self::getCredentials()['site_id'];
    }

    public static function getSiteSecret(): string
    {
        return self::getCredentials()['site_secret'];
    }

    public static function getApiBaseUrl(): string
    {
        if (! self::isConfigured()) {
            return '';
        }
        $u = trim(self::getCredentials()['api_base']);

        return $u !== '' ? esc_url_raw($u) : '';
    }

    public static function isConfigured(): bool
    {
        $c = self::getCredentials();

        return $c['site_id'] !== '' && $c['site_secret'] !== '' && trim($c['api_base']) !== '';
    }

    /**
     * @return array{site_id: string, api_key: string, site_secret: string, api_base: string}
     */
    private static function emptyCreds(): array
    {
        return [
            'site_id' => '',
            'api_key' => '',
            'site_secret' => '',
            'api_base' => '',
        ];
    }

    public static function vulnerabilityScannerEnabled(): bool
    {
        return (bool) get_option('ariasesu_vuln_scanner_enabled', false);
    }

    public static function setVulnerabilityScannerEnabled(bool $on): void
    {
        update_option('ariasesu_vuln_scanner_enabled', $on, false);
    }

    public static function getFailMode(): string
    {
        $m = get_option('ariasesu_fail_mode', 'open');
        return is_string($m) && $m === 'closed' ? 'closed' : 'open';
    }

    public static function setFailMode(string $mode): void
    {
        update_option('ariasesu_fail_mode', $mode === 'closed' ? 'closed' : 'open', false);
    }

    public static function getTrustedProxyHeaders(): array
    {
        $h = get_option('ariasesu_trusted_proxy_headers', ['REMOTE_ADDR']);
        return is_array($h) && $h !== [] ? $h : ['REMOTE_ADDR'];
    }

    public static function setTrustedProxyHeaders(array $headers): void
    {
        update_option('ariasesu_trusted_proxy_headers', array_values(array_map('strval', $headers)), false);
    }

    public static function getWafCacheTtl(): int
    {
        $t = (int) get_option('ariasesu_waf_cache_ttl', 60);
        return max(5, min(600, $t));
    }

    public static function getWebhookUrl(string $channel): string
    {
        $k = $channel === 'telegram' ? 'ariasesu_webhook_telegram' : 'ariasesu_webhook_slack';
        $v = get_option($k, '');

        return is_string($v) ? $v : '';
    }

    public static function setWebhookUrl(string $channel, string $url): void
    {
        $k = $channel === 'telegram' ? 'ariasesu_webhook_telegram' : 'ariasesu_webhook_slack';
        update_option($k, $url, false);
    }

    public static function sandboxAllowed(): bool
    {
        return (bool) get_option('ariasesu_sandbox_consent', false);
    }

    public static function setSandboxConsent(bool $on): void
    {
        update_option('ariasesu_sandbox_consent', $on, false);
    }

    public static function honeypotLoginEnabled(): bool
    {
        return (bool) get_option('ariasesu_honeypot_login', false);
    }

    public static function setHoneypotLoginEnabled(bool $on): void
    {
        update_option('ariasesu_honeypot_login', $on, false);
    }

    public static function getLoginSecret(): string
    {
        $s = get_option('ariasesu_login_secret', '');
        if (! is_string($s) || $s === '') {
            $s = wp_generate_password(48, false, false);
            update_option('ariasesu_login_secret', $s, false);
        }

        return $s;
    }

    public static function formHoneypotEnabled(): bool
    {
        return (bool) get_option('ariasesu_form_honeypot', true);
    }

    public static function setFormHoneypotEnabled(bool $on): void
    {
        update_option('ariasesu_form_honeypot', $on, false);
    }

    public static function sqlMonitorExtendedEnabled(): bool
    {
        return (bool) get_option('ariasesu_sql_monitor_extended', false);
    }

    public static function setSqlMonitorExtendedEnabled(bool $on): void
    {
        update_option('ariasesu_sql_monitor_extended', $on, false);
    }

    public static function getCspHeader(): string
    {
        $v = get_option('ariasesu_csp_header', '');

        return is_string($v) ? $v : '';
    }

    public static function setCspHeader(string $value): void
    {
        update_option('ariasesu_csp_header', $value, false);
    }

    public static function getXFrameOptions(): string
    {
        $v = get_option('ariasesu_x_frame_options', null);
        if ($v === null) {
            return 'SAMEORIGIN';
        }

        return is_string($v) ? trim($v) : '';
    }

    public static function setXFrameOptions(string $value): void
    {
        update_option('ariasesu_x_frame_options', trim($value), true);
    }

    public static function nosniffHeaderEnabled(): bool
    {
        return (bool) get_option('ariasesu_x_content_type_nosniff', true);
    }

    public static function setNosniffHeaderEnabled(bool $on): void
    {
        update_option('ariasesu_x_content_type_nosniff', $on, false);
    }

    public static function behavioralAnalysisEnabled(): bool
    {
        return (bool) get_option('ariasesu_behavioral_analysis', false);
    }

    public static function setBehavioralAnalysisEnabled(bool $on): void
    {
        update_option('ariasesu_behavioral_analysis', $on, false);
    }

    public static function getRapidNavThreshold(): int
    {
        $t = (int) get_option('ariasesu_rapid_nav_threshold', 45);

        return max(10, min(300, $t));
    }

    public static function setRapidNavThreshold(int $value): void
    {
        update_option('ariasesu_rapid_nav_threshold', max(10, min(300, $value)), false);
    }

    public static function getLogRetentionDays(): int
    {
        $d = (int) get_option('ariasesu_log_retention_days', 90);

        return max(7, min(3650, $d));
    }

    public static function setLogRetentionDays(int $days): void
    {
        update_option('ariasesu_log_retention_days', max(7, min(3650, $days)), false);
    }

    public static function getGenericWebhookUrl(): string
    {
        $v = get_option('ariasesu_webhook_generic', '');

        return is_string($v) ? $v : '';
    }

    public static function setGenericWebhookUrl(string $url): void
    {
        update_option('ariasesu_webhook_generic', $url !== '' ? esc_url_raw($url) : '', false);
    }

    /**
     * @return array<string, mixed>
     */
    public static function getSyncableSecuritySnapshot(): array
    {
        return [
            'fail_mode' => self::getFailMode(),
            'waf_cache_ttl' => self::getWafCacheTtl(),
            'honeypot_login' => self::honeypotLoginEnabled(),
            'form_honeypot' => self::formHoneypotEnabled(),
            'sql_monitor_extended' => self::sqlMonitorExtendedEnabled(),
            'behavioral_analysis' => self::behavioralAnalysisEnabled(),
            'csp_configured' => self::getCspHeader() !== '',
            'x_frame_options' => self::getXFrameOptions(),
            'nosniff' => self::nosniffHeaderEnabled(),
            'table_prefix' => isset($GLOBALS['wpdb']->prefix) ? (string) $GLOBALS['wpdb']->prefix : '',
            'ua_filter' => self::userAgentFilterEnabled(),
            'login_intel_fail' => self::getLoginIntelFailMode(),
            'xmlrpc_disabled' => self::xmlrpcDisabled(),
            'device_fingerprint' => self::deviceFingerprintEnabled(),
            'local_waf' => self::localWafEnabled(),
            'geo_mode' => self::getGeoMode(),
            'hardening_file_editor' => self::hardeningFileEditorEnabled(),
            'hardening_user_enum' => self::hardeningUserEnumEnabled(),
            'hardening_rest_lock' => self::hardeningRestLockEnabled(),
            'hsts' => self::hstsEnabled(),
            'checksum' => self::checksumEnabled(),
            'audit_log' => self::auditLogEnabled(),
        ];
    }

    public static function userAgentFilterEnabled(): bool
    {
        return (bool) get_option('ariasesu_ua_filter_enabled', true);
    }

    public static function setUserAgentFilterEnabled(bool $on): void
    {
        update_option('ariasesu_ua_filter_enabled', $on, false);
    }

    /**
     * When IP intel API fails: open = assume low risk; strict = assume high risk (stricter rate limits).
     */
    public static function getLoginIntelFailMode(): string
    {
        $m = get_option('ariasesu_login_intel_fail', 'open');

        return is_string($m) && $m === 'strict' ? 'strict' : 'open';
    }

    public static function setLoginIntelFailMode(string $mode): void
    {
        update_option('ariasesu_login_intel_fail', $mode === 'strict' ? 'strict' : 'open', false);
    }

    public static function xmlrpcDisabled(): bool
    {
        return (bool) get_option('ariasesu_xmlrpc_disabled', false);
    }

    public static function setXmlrpcDisabled(bool $on): void
    {
        update_option('ariasesu_xmlrpc_disabled', $on, false);
    }

    public static function deviceFingerprintEnabled(): bool
    {
        return (bool) get_option('ariasesu_device_fingerprint', true);
    }

    public static function setDeviceFingerprintEnabled(bool $on): void
    {
        update_option('ariasesu_device_fingerprint', $on, false);
    }

    public static function useActionScheduler(): bool
    {
        return (bool) get_option('ariasesu_use_action_scheduler', true);
    }

    public static function setUseActionScheduler(bool $on): void
    {
        update_option('ariasesu_use_action_scheduler', $on, false);
    }

    public static function blockPhpUploadsEnabled(): bool
    {
        return (bool) get_option('ariasesu_block_php_uploads', false);
    }

    public static function setBlockPhpUploadsEnabled(bool $on): void
    {
        update_option('ariasesu_block_php_uploads', $on, false);
    }

    public static function geoBlockingEnabled(): bool
    {
        return (bool) get_option('ariasesu_geo_blocking_enabled', false);
    }

    public static function setGeoBlockingEnabled(bool $on): void
    {
        update_option('ariasesu_geo_blocking_enabled', $on, false);
    }

    public static function cloudflareIntegrationEnabled(): bool
    {
        return (bool) get_option('ariasesu_cf_integration_enabled', false);
    }

    public static function setCloudflareIntegrationEnabled(bool $on): void
    {
        update_option('ariasesu_cf_integration_enabled', $on, false);
    }

    public static function getCloudflareZoneId(): string
    {
        return (string) get_option('ariasesu_cf_zone_id', '');
    }

    public static function setCloudflareZoneId(string $id): void
    {
        update_option('ariasesu_cf_zone_id', $id, false);
    }

    public static function getCloudflareApiToken(): string
    {
        $raw = get_option('ariasesu_cf_api_token', '');
        if (! is_string($raw) || $raw === '') {
            return '';
        }
        if (strpos($raw, 'enc:') === 0) {
            try {
                return Vault::decrypt(substr($raw, 4));
            } catch (\Throwable $e) {
                return '';
            }
        }

        return $raw;
    }

    public static function setCloudflareApiToken(string $token): void
    {
        $token = trim($token);
        if ($token === '') {
            update_option('ariasesu_cf_api_token', '', false);

            return;
        }
        try {
            update_option('ariasesu_cf_api_token', 'enc:' . Vault::encrypt($token), false);
        } catch (\Throwable $e) {
            update_option('ariasesu_cf_api_token', '', false);
        }
    }

    public static function hideLoginEnabled(): bool
    {
        return (bool) get_option('ariasesu_hide_login_enabled', false);
    }

    public static function setHideLoginEnabled(bool $on): void
    {
        update_option('ariasesu_hide_login_enabled', $on, false);
    }

    public static function magicLinkEnabled(): bool
    {
        return (bool) get_option('ariasesu_magic_link_enabled', false);
    }

    public static function setMagicLinkEnabled(bool $on): void
    {
        update_option('ariasesu_magic_link_enabled', $on, false);
    }

    public static function scannerEnabled(): bool
    {
        return (bool) get_option('ariasesu_scanner_enabled', false);
    }

    public static function setScannerEnabled(bool $on): void
    {
        update_option('ariasesu_scanner_enabled', $on, false);
    }

    public static function liveTrafficEnabled(): bool
    {
        return (bool) get_option('ariasesu_live_traffic_enabled', false);
    }

    public static function setLiveTrafficEnabled(bool $on): void
    {
        update_option('ariasesu_live_traffic_enabled', $on, true);
    }

    public static function localWafEnabled(): bool
    {
        return (bool) get_option('ariasesu_local_waf_enabled', true);
    }

    public static function setLocalWafEnabled(bool $on): void
    {
        update_option('ariasesu_local_waf_enabled', $on, true);
    }

    /**
     * @return list<string>
     */
    public static function getIpAllowlist(): array
    {
        return self::stringListOption('ariasesu_ip_allowlist');
    }

    /**
     * @param list<string> $list
     */
    public static function setIpAllowlist(array $list): void
    {
        update_option('ariasesu_ip_allowlist', array_values($list), false);
    }

    /**
     * @return list<string>
     */
    public static function getIpBlocklist(): array
    {
        return self::stringListOption('ariasesu_ip_blocklist');
    }

    /**
     * @param list<string> $list
     */
    public static function setIpBlocklist(array $list): void
    {
        update_option('ariasesu_ip_blocklist', array_values($list), false);
    }

    /**
     * @return list<array<string, string>>
     */
    public static function getCustomWafRules(): array
    {
        $raw = get_option('ariasesu_custom_waf_rules', []);

        return is_array($raw) ? $raw : [];
    }

    /**
     * @param list<array<string, string>> $rules
     */
    public static function setCustomWafRules(array $rules): void
    {
        update_option('ariasesu_custom_waf_rules', $rules, false);
    }

    public static function wafChallengeEnabled(): bool
    {
        return (bool) get_option('ariasesu_waf_challenge_enabled', true);
    }

    public static function setWafChallengeEnabled(bool $on): void
    {
        update_option('ariasesu_waf_challenge_enabled', $on, false);
    }

    public static function getGeoMode(): string
    {
        if (self::geoBlockingEnabled() && get_option('ariasesu_geo_mode', '') === '') {
            return 'block';
        }
        $mode = (string) get_option('ariasesu_geo_mode', 'off');

        return in_array($mode, ['off', 'block', 'allow'], true) ? $mode : 'off';
    }

    public static function setGeoMode(string $mode): void
    {
        $mode = in_array($mode, ['off', 'block', 'allow'], true) ? $mode : 'off';
        update_option('ariasesu_geo_mode', $mode, false);
        self::setGeoBlockingEnabled($mode !== 'off');
    }

    /**
     * @return list<string>
     */
    public static function getGeoCountries(): array
    {
        $raw = get_option('ariasesu_geo_countries', get_option('ariasesu_geo_blocked_countries', []));
        if (! is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $code) {
            $code = strtoupper(sanitize_text_field((string) $code));
            if (preg_match('/^[A-Z]{2}$/', $code)) {
                $out[] = $code;
            }
        }

        return array_values(array_unique($out));
    }

    /**
     * @param list<string> $codes
     */
    public static function setGeoCountries(array $codes): void
    {
        $clean = [];
        foreach ($codes as $code) {
            $code = strtoupper(sanitize_text_field((string) $code));
            if (preg_match('/^[A-Z]{2}$/', $code)) {
                $clean[] = $code;
            }
        }
        $clean = array_values(array_unique($clean));
        update_option('ariasesu_geo_countries', $clean, false);
        update_option('ariasesu_geo_blocked_countries', $clean, false);
    }

    public static function hardeningFileEditorEnabled(): bool
    {
        return (bool) get_option('ariasesu_hardening_file_editor', false);
    }

    public static function setHardeningFileEditorEnabled(bool $on): void
    {
        update_option('ariasesu_hardening_file_editor', $on, false);
    }

    public static function hardeningUserEnumEnabled(): bool
    {
        return (bool) get_option('ariasesu_hardening_user_enum', false);
    }

    public static function setHardeningUserEnumEnabled(bool $on): void
    {
        update_option('ariasesu_hardening_user_enum', $on, false);
    }

    public static function hardeningRestLockEnabled(): bool
    {
        return (bool) get_option('ariasesu_hardening_rest_lock', false);
    }

    public static function setHardeningRestLockEnabled(bool $on): void
    {
        update_option('ariasesu_hardening_rest_lock', $on, false);
    }

    public static function hardeningAppPasswordsDisabled(): bool
    {
        return (bool) get_option('ariasesu_hardening_app_passwords', false);
    }

    public static function setHardeningAppPasswordsDisabled(bool $on): void
    {
        update_option('ariasesu_hardening_app_passwords', $on, false);
    }

    public static function hardeningForceSslEnabled(): bool
    {
        return (bool) get_option('ariasesu_hardening_force_ssl', false);
    }

    public static function setHardeningForceSslEnabled(bool $on): void
    {
        update_option('ariasesu_hardening_force_ssl', $on, false);
    }

    public static function hardeningSecureCookiesEnabled(): bool
    {
        return (bool) get_option('ariasesu_hardening_secure_cookies', false);
    }

    public static function setHardeningSecureCookiesEnabled(bool $on): void
    {
        update_option('ariasesu_hardening_secure_cookies', $on, false);
    }

    public static function getXmlrpcMode(): string
    {
        $mode = (string) get_option('ariasesu_xmlrpc_mode', '');
        if ($mode === '' && self::xmlrpcDisabled()) {
            return 'disabled';
        }

        return in_array($mode, ['off', 'disabled', 'pingback'], true) ? $mode : 'off';
    }

    public static function setXmlrpcMode(string $mode): void
    {
        $mode = in_array($mode, ['off', 'disabled', 'pingback'], true) ? $mode : 'off';
        update_option('ariasesu_xmlrpc_mode', $mode, false);
        self::setXmlrpcDisabled($mode === 'disabled');
    }

    public static function passwordPolicyEnabled(): bool
    {
        return (bool) get_option('ariasesu_password_policy', false);
    }

    public static function setPasswordPolicyEnabled(bool $on): void
    {
        update_option('ariasesu_password_policy', $on, false);
    }

    public static function getPasswordMinLength(): int
    {
        return max(8, min(128, (int) get_option('ariasesu_password_min_length', 10)));
    }

    public static function setPasswordMinLength(int $len): void
    {
        update_option('ariasesu_password_min_length', max(8, min(128, $len)), false);
    }

    public static function hibpEnabled(): bool
    {
        return (bool) get_option('ariasesu_hibp_enabled', false);
    }

    public static function setHibpEnabled(bool $on): void
    {
        update_option('ariasesu_hibp_enabled', $on, false);
    }

    /**
     * @return list<string>
     */
    public static function getTotpForceRoles(): array
    {
        $raw = get_option('ariasesu_totp_force_roles', []);

        return is_array($raw) ? array_values(array_map('strval', $raw)) : [];
    }

    /**
     * @param list<string> $roles
     */
    public static function setTotpForceRoles(array $roles): void
    {
        update_option('ariasesu_totp_force_roles', array_values($roles), false);
    }

    public static function loginAlertsEnabled(): bool
    {
        return (bool) get_option('ariasesu_login_alerts', true);
    }

    public static function setLoginAlertsEnabled(bool $on): void
    {
        update_option('ariasesu_login_alerts', $on, false);
    }

    /**
     * @return list<string>
     */
    public static function getAdminIpAllowlist(): array
    {
        return self::stringListOption('ariasesu_admin_ip_allowlist');
    }

    /**
     * @param list<string> $list
     */
    public static function setAdminIpAllowlist(array $list): void
    {
        update_option('ariasesu_admin_ip_allowlist', array_values($list), false);
    }

    public static function auditLogEnabled(): bool
    {
        return (bool) get_option('ariasesu_audit_log', true);
    }

    public static function setAuditLogEnabled(bool $on): void
    {
        update_option('ariasesu_audit_log', $on, false);
    }

    public static function emailDigestEnabled(): bool
    {
        return (bool) get_option('ariasesu_email_digest', false);
    }

    public static function setEmailDigestEnabled(bool $on): void
    {
        update_option('ariasesu_email_digest', $on, false);
    }

    public static function autoQuarantineEnabled(): bool
    {
        return (bool) get_option('ariasesu_auto_quarantine', false);
    }

    public static function setAutoQuarantineEnabled(bool $on): void
    {
        update_option('ariasesu_auto_quarantine', $on, false);
    }

    public static function checksumEnabled(): bool
    {
        return (bool) get_option('ariasesu_checksum_enabled', false);
    }

    public static function setChecksumEnabled(bool $on): void
    {
        update_option('ariasesu_checksum_enabled', $on, false);
    }

    public static function hstsEnabled(): bool
    {
        return (bool) get_option('ariasesu_hsts_enabled', false);
    }

    public static function setHstsEnabled(bool $on): void
    {
        update_option('ariasesu_hsts_enabled', $on, false);
    }

    public static function getHstsMaxAge(): int
    {
        return max(300, min(63072000, (int) get_option('ariasesu_hsts_max_age', 15552000)));
    }

    public static function setHstsMaxAge(int $age): void
    {
        update_option('ariasesu_hsts_max_age', max(300, min(63072000, $age)), false);
    }

    public static function getReferrerPolicy(): string
    {
        $v = get_option('ariasesu_referrer_policy', 'strict-origin-when-cross-origin');

        return is_string($v) ? $v : 'strict-origin-when-cross-origin';
    }

    public static function setReferrerPolicy(string $value): void
    {
        update_option('ariasesu_referrer_policy', $value, false);
    }

    public static function getPermissionsPolicy(): string
    {
        $v = get_option('ariasesu_permissions_policy', '');

        return is_string($v) ? $v : '';
    }

    public static function setPermissionsPolicy(string $value): void
    {
        update_option('ariasesu_permissions_policy', $value, false);
    }

    public static function getHideLoginSlug(): string
    {
        $slug = get_option('ariasesu_hide_login_slug', 'wps-login');

        return is_string($slug) && $slug !== '' ? sanitize_title($slug) : 'wps-login';
    }

    public static function setHideLoginSlug(string $slug): void
    {
        $slug = sanitize_title($slug);
        update_option('ariasesu_hide_login_slug', $slug !== '' ? $slug : 'wps-login', false);
    }

    public static function endpointRateLimitEnabled(): bool
    {
        return (bool) get_option('ariasesu_endpoint_rate_limit', true);
    }

    public static function setEndpointRateLimitEnabled(bool $on): void
    {
        update_option('ariasesu_endpoint_rate_limit', $on, false);
    }

    public static function wooProtectionEnabled(): bool
    {
        return (bool) get_option('ariasesu_woo_protection', true);
    }

    public static function setWooProtectionEnabled(bool $on): void
    {
        update_option('ariasesu_woo_protection', $on, false);
    }

    public static function virtualPatchEnabled(): bool
    {
        return (bool) get_option('ariasesu_virtual_patch', false);
    }

    public static function setVirtualPatchEnabled(bool $on): void
    {
        update_option('ariasesu_virtual_patch', $on, false);
    }

    /**
     * @return list<array<string, string>>
     */
    public static function getVirtualPatches(): array
    {
        $raw = get_option('ariasesu_virtual_patches', []);

        return is_array($raw) ? $raw : [];
    }

    /**
     * @param list<array<string, string>> $rules
     */
    public static function setVirtualPatches(array $rules): void
    {
        update_option('ariasesu_virtual_patches', $rules, false);
    }

    public static function getWafMode(): string
    {
        $m = get_option('ariasesu_waf_mode', 'block');

        return is_string($m) && $m === 'monitor' ? 'monitor' : 'block';
    }

    public static function setWafMode(string $mode): void
    {
        update_option('ariasesu_waf_mode', $mode === 'monitor' ? 'monitor' : 'block', false);
    }

    public static function getPowDifficulty(): int
    {
        return max(2, min(5, (int) get_option('ariasesu_pow_difficulty', 3)));
    }

    public static function setPowDifficulty(int $zeros): void
    {
        update_option('ariasesu_pow_difficulty', max(2, min(5, $zeros)), false);
    }

    public static function uploadScannerEnabled(): bool
    {
        return (bool) get_option('ariasesu_upload_scanner_enabled', true);
    }

    public static function setUploadScannerEnabled(bool $on): void
    {
        update_option('ariasesu_upload_scanner_enabled', $on, false);
    }

    public static function notFoundMonitorEnabled(): bool
    {
        return (bool) get_option('ariasesu_404_monitor_enabled', false);
    }

    public static function setNotFoundMonitorEnabled(bool $on): void
    {
        update_option('ariasesu_404_monitor_enabled', $on, false);
    }

    public static function getNotFoundThreshold(): int
    {
        return max(5, min(200, (int) get_option('ariasesu_404_threshold', 20)));
    }

    public static function setNotFoundThreshold(int $threshold): void
    {
        update_option('ariasesu_404_threshold', max(5, min(200, $threshold)), false);
    }

    public static function getNotFoundBanMinutes(): int
    {
        return max(5, min(10080, (int) get_option('ariasesu_404_ban_minutes', 60)));
    }

    public static function setNotFoundBanMinutes(int $minutes): void
    {
        update_option('ariasesu_404_ban_minutes', max(5, min(10080, $minutes)), false);
    }

    public static function cspReportOnlyEnabled(): bool
    {
        return (bool) get_option('ariasesu_csp_report_only', false);
    }

    public static function setCspReportOnlyEnabled(bool $on): void
    {
        update_option('ariasesu_csp_report_only', $on, false);
    }

    /**
     * @return list<string>
     */
    public static function getTrustedProxyCidrs(): array
    {
        return self::stringListOption('ariasesu_trusted_proxy_cidrs');
    }

    /**
     * @param list<string> $cidrs
     */
    public static function setTrustedProxyCidrs(array $cidrs): void
    {
        update_option('ariasesu_trusted_proxy_cidrs', array_values($cidrs), false);
    }

    public static function syncCloudflareIpsEnabled(): bool
    {
        return (bool) get_option('ariasesu_sync_cf_ips', false);
    }

    public static function setSyncCloudflareIpsEnabled(bool $on): void
    {
        update_option('ariasesu_sync_cf_ips', $on, false);
    }

    public static function getAlertCooldown(): int
    {
        return max(0, min(86400, (int) get_option('ariasesu_alert_cooldown', 300)));
    }

    public static function setAlertCooldown(int $seconds): void
    {
        update_option('ariasesu_alert_cooldown', max(0, min(86400, $seconds)), false);
    }

    public static function passkeysEnabled(): bool
    {
        return (bool) get_option('ariasesu_passkeys_enabled', true);
    }

    public static function setPasskeysEnabled(bool $on): void
    {
        update_option('ariasesu_passkeys_enabled', $on, false);
    }

    public static function lockdownModeEnabled(): bool
    {
        return (bool) get_option('ariasesu_lockdown_mode', false);
    }

    public static function setLockdownModeEnabled(bool $on): void
    {
        update_option('ariasesu_lockdown_mode', $on, false);
    }

    /**
     * @return list<string>
     */
    public static function getGeoLoginCountries(): array
    {
        $raw = get_option('ariasesu_geo_login_countries', []);
        if (! is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $code) {
            $code = strtoupper(sanitize_text_field((string) $code));
            if (preg_match('/^[A-Z]{2}$/', $code)) {
                $out[] = $code;
            }
        }

        return array_values(array_unique($out));
    }

    /**
     * @param list<string> $codes
     */
    public static function setGeoLoginCountries(array $codes): void
    {
        $clean = [];
        foreach ($codes as $code) {
            $code = strtoupper(sanitize_text_field((string) $code));
            if (preg_match('/^[A-Z]{2}$/', $code)) {
                $clean[] = $code;
            }
        }
        update_option('ariasesu_geo_login_countries', array_values(array_unique($clean)), false);
    }

    public static function botTrapEnabled(): bool
    {
        return (bool) get_option('ariasesu_bot_trap_enabled', false);
    }

    public static function setBotTrapEnabled(bool $on): void
    {
        update_option('ariasesu_bot_trap_enabled', $on, false);
    }

    public static function getBotTrapSlug(): string
    {
        $slug = get_option('ariasesu_bot_trap_slug', 'aria-bot-trap');

        return is_string($slug) && $slug !== '' ? sanitize_title($slug) : 'aria-bot-trap';
    }

    public static function setBotTrapSlug(string $slug): void
    {
        $slug = sanitize_title($slug);
        update_option('ariasesu_bot_trap_slug', $slug !== '' ? $slug : 'aria-bot-trap', false);
    }

    public static function getMaxSessions(): int
    {
        return max(0, min(20, (int) get_option('ariasesu_max_sessions', 0)));
    }

    public static function setMaxSessions(int $max): void
    {
        update_option('ariasesu_max_sessions', max(0, min(20, $max)), false);
    }

    public static function getIdleTimeoutMinutes(): int
    {
        return max(0, min(1440, (int) get_option('ariasesu_idle_timeout_minutes', 0)));
    }

    public static function setIdleTimeoutMinutes(int $minutes): void
    {
        update_option('ariasesu_idle_timeout_minutes', max(0, min(1440, $minutes)), false);
    }

    public static function getBehavioralAction(): string
    {
        $a = (string) get_option('ariasesu_behavioral_action', 'log');

        return in_array($a, ['log', 'challenge', 'temp_ban'], true) ? $a : 'log';
    }

    public static function setBehavioralAction(string $action): void
    {
        $action = in_array($action, ['log', 'challenge', 'temp_ban'], true) ? $action : 'log';
        update_option('ariasesu_behavioral_action', $action, false);
    }

    public static function freeVulnScannerEnabled(): bool
    {
        return (bool) get_option('ariasesu_free_vuln_scanner_enabled', false);
    }

    public static function setFreeVulnScannerEnabled(bool $on): void
    {
        update_option('ariasesu_free_vuln_scanner_enabled', $on, false);
    }

    /**
     * @return list<string>
     */
    private static function stringListOption(string $key): array
    {
        $raw = get_option($key, []);
        if (is_string($raw)) {
            $raw = preg_split('/\r\n|\r|\n/', $raw) ?: [];
        }
        if (! is_array($raw)) {
            return [];
        }

        return array_values(array_filter(array_map('strval', $raw), static function (string $v): bool {
            return $v !== '';
        }));
    }
}

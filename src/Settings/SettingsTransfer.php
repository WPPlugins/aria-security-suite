<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Settings;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Util\IpMatcher;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Exports and imports non-secret Aria Security Suite configuration as JSON.
 */
final class SettingsTransfer
{
    /**
     * @return array<string, mixed>
     */
    public static function exportArray(): array
    {
        return [
            'schema' => 'aria-security-suite-settings-v1',
            'version' => defined('ARIASECU_VERSION') ? ARIASECU_VERSION : '1.4.0',
            'exported_at' => gmdate('c'),
            'settings' => [
                'fail_mode' => Options::getFailMode(),
                'waf_mode' => Options::getWafMode(),
                'pow_difficulty' => Options::getPowDifficulty(),
                'waf_cache_ttl' => Options::getWafCacheTtl(),
                'local_waf_enabled' => Options::localWafEnabled(),
                'waf_challenge_enabled' => Options::wafChallengeEnabled(),
                'upload_scanner_enabled' => Options::uploadScannerEnabled(),
                'not_found_monitor_enabled' => Options::notFoundMonitorEnabled(),
                'not_found_threshold' => Options::getNotFoundThreshold(),
                'not_found_ban_minutes' => Options::getNotFoundBanMinutes(),
                'block_php_uploads' => Options::blockPhpUploadsEnabled(),
                'ua_filter_enabled' => Options::userAgentFilterEnabled(),
                'virtual_patch_enabled' => Options::virtualPatchEnabled(),
                'trusted_proxy_headers' => Options::getTrustedProxyHeaders(),
                'trusted_proxy_cidrs' => Options::getTrustedProxyCidrs(),
                'sync_cf_ips' => Options::syncCloudflareIpsEnabled(),
                'ip_allowlist' => Options::getIpAllowlist(),
                'ip_blocklist' => Options::getIpBlocklist(),
                'custom_waf_rules' => Options::getCustomWafRules(),
                'geo_mode' => Options::getGeoMode(),
                'geo_countries' => Options::getGeoCountries(),
                'geo_login_countries' => Options::getGeoLoginCountries(),
                'login_intel_fail' => Options::getLoginIntelFailMode(),
                'xmlrpc_mode' => Options::getXmlrpcMode(),
                'device_fingerprint' => Options::deviceFingerprintEnabled(),
                'max_sessions' => Options::getMaxSessions(),
                'idle_timeout_minutes' => Options::getIdleTimeoutMinutes(),
                'hide_login_enabled' => Options::hideLoginEnabled(),
                'hide_login_slug' => Options::getHideLoginSlug(),
                'magic_link_enabled' => Options::magicLinkEnabled(),
                'passkeys_enabled' => Options::passkeysEnabled(),
                'login_alerts' => Options::loginAlertsEnabled(),
                'endpoint_rate_limit' => Options::endpointRateLimitEnabled(),
                'admin_ip_allowlist' => Options::getAdminIpAllowlist(),
                'totp_force_roles' => Options::getTotpForceRoles(),
                'password_policy' => Options::passwordPolicyEnabled(),
                'password_min_length' => Options::getPasswordMinLength(),
                'hibp_enabled' => Options::hibpEnabled(),
                'honeypot_login' => Options::honeypotLoginEnabled(),
                'form_honeypot' => Options::formHoneypotEnabled(),
                'bot_trap_enabled' => Options::botTrapEnabled(),
                'bot_trap_slug' => Options::getBotTrapSlug(),
                'sql_monitor_extended' => Options::sqlMonitorExtendedEnabled(),
                'behavioral_analysis' => Options::behavioralAnalysisEnabled(),
                'behavioral_action' => Options::getBehavioralAction(),
                'rapid_nav_threshold' => Options::getRapidNavThreshold(),
                'hardening_file_editor' => Options::hardeningFileEditorEnabled(),
                'hardening_user_enum' => Options::hardeningUserEnumEnabled(),
                'hardening_rest_lock' => Options::hardeningRestLockEnabled(),
                'hardening_app_passwords' => Options::hardeningAppPasswordsDisabled(),
                'hardening_force_ssl' => Options::hardeningForceSslEnabled(),
                'hardening_secure_cookies' => Options::hardeningSecureCookiesEnabled(),
                'x_frame_options' => Options::getXFrameOptions(),
                'nosniff' => Options::nosniffHeaderEnabled(),
                'csp_header' => Options::getCspHeader(),
                'csp_report_only' => Options::cspReportOnlyEnabled(),
                'hsts_enabled' => Options::hstsEnabled(),
                'hsts_max_age' => Options::getHstsMaxAge(),
                'referrer_policy' => Options::getReferrerPolicy(),
                'permissions_policy' => Options::getPermissionsPolicy(),
                'woo_protection' => Options::wooProtectionEnabled(),
                'scanner_enabled' => Options::scannerEnabled(),
                'free_vuln_scanner_enabled' => Options::freeVulnScannerEnabled(),
                'checksum_enabled' => Options::checksumEnabled(),
                'auto_quarantine' => Options::autoQuarantineEnabled(),
                'live_traffic_enabled' => Options::liveTrafficEnabled(),
                'audit_log' => Options::auditLogEnabled(),
                'log_retention_days' => Options::getLogRetentionDays(),
                'email_digest' => Options::emailDigestEnabled(),
                'alert_cooldown' => Options::getAlertCooldown(),
                'use_action_scheduler' => Options::useActionScheduler(),
            ],
        ];
    }

    public static function exportJson(): string
    {
        $json = wp_json_encode(self::exportArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        return is_string($json) ? $json : '{}';
    }

    /**
     * @return array{ok: bool, imported: int, error?: string}
     */
    public static function importJson(string $json): array
    {
        $decoded = json_decode($json, true);
        if (! is_array($decoded) || ! isset($decoded['settings']) || ! is_array($decoded['settings'])) {
            return ['ok' => false, 'imported' => 0, 'error' => 'invalid_json'];
        }
        if (isset($decoded['schema']) && $decoded['schema'] !== 'aria-security-suite-settings-v1') {
            return ['ok' => false, 'imported' => 0, 'error' => 'unsupported_schema'];
        }
        $s = $decoded['settings'];
        $count = 0;

        $applyBool = static function (string $key, callable $setter) use ($s, &$count): void {
            if (array_key_exists($key, $s)) {
                $setter((bool) $s[$key]);
                $count++;
            }
        };
        $applyInt = static function (string $key, callable $setter) use ($s, &$count): void {
            if (array_key_exists($key, $s)) {
                $setter((int) $s[$key]);
                $count++;
            }
        };

        if (isset($s['fail_mode'])) { Options::setFailMode((string) $s['fail_mode']); $count++; }
        if (isset($s['waf_mode'])) { Options::setWafMode((string) $s['waf_mode']); $count++; }
        $applyInt('pow_difficulty', [Options::class, 'setPowDifficulty']);
        if (isset($s['waf_cache_ttl'])) { update_option('ariasesu_waf_cache_ttl', max(5, min(600, (int) $s['waf_cache_ttl'])), false); $count++; }
        $applyBool('local_waf_enabled', [Options::class, 'setLocalWafEnabled']);
        $applyBool('waf_challenge_enabled', [Options::class, 'setWafChallengeEnabled']);
        $applyBool('upload_scanner_enabled', [Options::class, 'setUploadScannerEnabled']);
        $applyBool('not_found_monitor_enabled', [Options::class, 'setNotFoundMonitorEnabled']);
        $applyInt('not_found_threshold', [Options::class, 'setNotFoundThreshold']);
        $applyInt('not_found_ban_minutes', [Options::class, 'setNotFoundBanMinutes']);
        $applyBool('block_php_uploads', [Options::class, 'setBlockPhpUploadsEnabled']);
        $applyBool('ua_filter_enabled', [Options::class, 'setUserAgentFilterEnabled']);
        $applyBool('virtual_patch_enabled', [Options::class, 'setVirtualPatchEnabled']);
        if (isset($s['trusted_proxy_headers']) && is_array($s['trusted_proxy_headers'])) {
            Options::setTrustedProxyHeaders(RequestSanitizer::proxyHeaderNames(array_map('strval', $s['trusted_proxy_headers'])));
            $count++;
        }
        if (isset($s['trusted_proxy_cidrs']) && is_array($s['trusted_proxy_cidrs'])) {
            Options::setTrustedProxyCidrs(IpMatcher::parseList(implode("\n", array_map('strval', $s['trusted_proxy_cidrs']))));
            $count++;
        }
        $applyBool('sync_cf_ips', [Options::class, 'setSyncCloudflareIpsEnabled']);
        if (isset($s['ip_allowlist']) && is_array($s['ip_allowlist'])) {
            Options::setIpAllowlist(IpMatcher::parseList(implode("\n", array_map('strval', $s['ip_allowlist']))));
            $count++;
        }
        if (isset($s['ip_blocklist']) && is_array($s['ip_blocklist'])) {
            Options::setIpBlocklist(IpMatcher::parseList(implode("\n", array_map('strval', $s['ip_blocklist']))));
            $count++;
        }
        if (isset($s['custom_waf_rules']) && is_array($s['custom_waf_rules'])) {
            $cleanRules = [];
            foreach ($s['custom_waf_rules'] as $idx => $r) {
                if (! is_array($r)) {
                    continue;
                }
                $type = sanitize_key((string) ($r['type'] ?? ''));
                $val = sanitize_text_field((string) ($r['value'] ?? ''));
                $act = ($r['action'] ?? 'block') === 'challenge' ? 'challenge' : 'block';
                if ($val !== '' && in_array($type, ['path_contains', 'query_contains', 'ua_contains'], true)) {
                    $cleanRules[] = ['id' => 'import-' . ((int) $idx + 1), 'type' => $type, 'value' => $val, 'action' => $act];
                }
            }
            Options::setCustomWafRules($cleanRules);
            $count++;
        }
        if (isset($s['geo_mode'])) { Options::setGeoMode((string) $s['geo_mode']); $count++; }
        if (isset($s['geo_countries']) && is_array($s['geo_countries'])) { Options::setGeoCountries(array_map('strval', $s['geo_countries'])); $count++; }
        if (isset($s['geo_login_countries']) && is_array($s['geo_login_countries'])) { Options::setGeoLoginCountries(array_map('strval', $s['geo_login_countries'])); $count++; }
        if (isset($s['login_intel_fail'])) { Options::setLoginIntelFailMode((string) $s['login_intel_fail']); $count++; }
        if (isset($s['xmlrpc_mode'])) { Options::setXmlrpcMode((string) $s['xmlrpc_mode']); $count++; }
        $applyBool('device_fingerprint', [Options::class, 'setDeviceFingerprintEnabled']);
        $applyInt('max_sessions', [Options::class, 'setMaxSessions']);
        $applyInt('idle_timeout_minutes', [Options::class, 'setIdleTimeoutMinutes']);
        $applyBool('hide_login_enabled', [Options::class, 'setHideLoginEnabled']);
        if (isset($s['hide_login_slug'])) { Options::setHideLoginSlug((string) $s['hide_login_slug']); $count++; }
        $applyBool('magic_link_enabled', [Options::class, 'setMagicLinkEnabled']);
        $applyBool('passkeys_enabled', [Options::class, 'setPasskeysEnabled']);
        $applyBool('login_alerts', [Options::class, 'setLoginAlertsEnabled']);
        $applyBool('endpoint_rate_limit', [Options::class, 'setEndpointRateLimitEnabled']);
        if (isset($s['admin_ip_allowlist']) && is_array($s['admin_ip_allowlist'])) {
            Options::setAdminIpAllowlist(IpMatcher::parseList(implode("\n", array_map('strval', $s['admin_ip_allowlist']))));
            $count++;
        }
        if (isset($s['totp_force_roles']) && is_array($s['totp_force_roles'])) {
            Options::setTotpForceRoles(array_values(array_map('sanitize_key', array_map('strval', $s['totp_force_roles']))));
            $count++;
        }
        $applyBool('password_policy', [Options::class, 'setPasswordPolicyEnabled']);
        $applyInt('password_min_length', [Options::class, 'setPasswordMinLength']);
        $applyBool('hibp_enabled', [Options::class, 'setHibpEnabled']);
        $applyBool('honeypot_login', [Options::class, 'setHoneypotLoginEnabled']);
        $applyBool('form_honeypot', [Options::class, 'setFormHoneypotEnabled']);
        $applyBool('bot_trap_enabled', [Options::class, 'setBotTrapEnabled']);
        if (isset($s['bot_trap_slug'])) { Options::setBotTrapSlug((string) $s['bot_trap_slug']); $count++; }
        $applyBool('sql_monitor_extended', [Options::class, 'setSqlMonitorExtendedEnabled']);
        $applyBool('behavioral_analysis', [Options::class, 'setBehavioralAnalysisEnabled']);
        if (isset($s['behavioral_action'])) { Options::setBehavioralAction((string) $s['behavioral_action']); $count++; }
        $applyInt('rapid_nav_threshold', [Options::class, 'setRapidNavThreshold']);
        $applyBool('hardening_file_editor', [Options::class, 'setHardeningFileEditorEnabled']);
        $applyBool('hardening_user_enum', [Options::class, 'setHardeningUserEnumEnabled']);
        $applyBool('hardening_rest_lock', [Options::class, 'setHardeningRestLockEnabled']);
        $applyBool('hardening_app_passwords', [Options::class, 'setHardeningAppPasswordsDisabled']);
        $applyBool('hardening_force_ssl', [Options::class, 'setHardeningForceSslEnabled']);
        $applyBool('hardening_secure_cookies', [Options::class, 'setHardeningSecureCookiesEnabled']);
        if (isset($s['x_frame_options'])) { Options::setXFrameOptions(sanitize_text_field((string) $s['x_frame_options'])); $count++; }
        $applyBool('nosniff', [Options::class, 'setNosniffHeaderEnabled']);
        if (isset($s['csp_header'])) { Options::setCspHeader(trim((string) preg_replace('/[\r\n]+/', ' ', sanitize_textarea_field((string) $s['csp_header'])))); $count++; }
        $applyBool('csp_report_only', [Options::class, 'setCspReportOnlyEnabled']);
        $applyBool('hsts_enabled', [Options::class, 'setHstsEnabled']);
        $applyInt('hsts_max_age', [Options::class, 'setHstsMaxAge']);
        if (isset($s['referrer_policy'])) { Options::setReferrerPolicy(sanitize_text_field((string) $s['referrer_policy'])); $count++; }
        if (isset($s['permissions_policy'])) { Options::setPermissionsPolicy(sanitize_text_field((string) $s['permissions_policy'])); $count++; }
        $applyBool('woo_protection', [Options::class, 'setWooProtectionEnabled']);
        $applyBool('scanner_enabled', [Options::class, 'setScannerEnabled']);
        $applyBool('free_vuln_scanner_enabled', [Options::class, 'setFreeVulnScannerEnabled']);
        $applyBool('checksum_enabled', [Options::class, 'setChecksumEnabled']);
        $applyBool('auto_quarantine', [Options::class, 'setAutoQuarantineEnabled']);
        $applyBool('live_traffic_enabled', [Options::class, 'setLiveTrafficEnabled']);
        $applyBool('audit_log', [Options::class, 'setAuditLogEnabled']);
        $applyInt('log_retention_days', [Options::class, 'setLogRetentionDays']);
        $applyBool('email_digest', [Options::class, 'setEmailDigestEnabled']);
        $applyInt('alert_cooldown', [Options::class, 'setAlertCooldown']);
        $applyBool('use_action_scheduler', [Options::class, 'setUseActionScheduler']);

        if (function_exists('wp_next_scheduled')) {
            \AriaSecuritySuite\Integrity\MalwareScanner::syncSchedule();
            \AriaSecuritySuite\Integrity\VulnerabilityScanner::syncSchedule();
            \AriaSecuritySuite\Reporting\EmailDigest::syncSchedule();
            if (Options::useActionScheduler() && \AriaSecuritySuite\Performance\ActionSchedulerBridge::available()) {
                \AriaSecuritySuite\Performance\ActionSchedulerBridge::ensureScheduled(true);
            } else {
                \AriaSecuritySuite\Performance\ActionSchedulerBridge::unscheduleAll(true);
            }
        }

        delete_transient('ariasesu_score_cache');
        RemoteLogger::log('settings_imported', 'notice', 'Aria settings imported from JSON', ['count' => $count]);

        return ['ok' => true, 'imported' => $count];
    }
}

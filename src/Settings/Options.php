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

  /** Placeholder shown in admin UI only — never used for outbound requests. */
    public const DEFAULT_API_BASE = 'https://api.example.com';

    /**
     * @return array{site_id: string, api_key: string, site_secret: string, api_base: string}
     */
    public static function getCredentials(): array
    {
        $raw = get_option(self::CRED_OPTION, '');
        if (! is_string($raw) || $raw === '') {
            return [
                'site_id' => '',
                'api_key' => '',
                'site_secret' => '',
                'api_base' => '',
            ];
        }
        try {
            $json = Vault::decrypt($raw);
            $data = json_decode($json, true);
            if (! is_array($data)) {
                return self::emptyCreds();
            }
            return [
                'site_id' => (string) ($data['site_id'] ?? ''),
                'api_key' => (string) ($data['api_key'] ?? ''),
                'site_secret' => (string) ($data['site_secret'] ?? ''),
                'api_base' => (string) ($data['api_base'] ?? ''),
            ];
        } catch (\Throwable $e) {
            return self::emptyCreds();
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

        return $c['site_id'] !== '' && $c['site_secret'] !== '';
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
        $h = get_option('ariasesu_trusted_proxy_headers', ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR']);
        return is_array($h) ? $h : ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR'];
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
        $v = get_option('ariasesu_x_frame_options', 'SAMEORIGIN');
        if (! is_string($v) || $v === '') {
            return 'SAMEORIGIN';
        }

        return $v;
    }

    public static function setXFrameOptions(string $value): void
    {
        update_option('ariasesu_x_frame_options', $value, false);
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
        return (string) get_option('ariasesu_cf_api_token', '');
    }

    public static function setCloudflareApiToken(string $token): void
    {
        update_option('ariasesu_cf_api_token', $token, false);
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
        return (bool) get_option('ariasesu_live_traffic_enabled', true);
    }

    public static function setLiveTrafficEnabled(bool $on): void
    {
        update_option('ariasesu_live_traffic_enabled', $on, false);
    }
}

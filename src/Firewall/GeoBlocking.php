<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;

final class GeoBlocking
{
    public static function register(): void
    {
        if (! (bool) get_option('ariasesu_geo_blocking_enabled', false)) {
            return;
        }

        add_action('init', [self::class, 'interceptRequest'], 1);
    }

    public static function interceptRequest(): void
    {
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return; // Don't block admins
        }

        $blockedCountries = get_option('ariasesu_geo_blocked_countries', []);
        if (! is_array($blockedCountries) || empty($blockedCountries)) {
            return;
        }

        $ip = ClientIp::get();
        if ($ip === '127.0.0.1' || $ip === '::1') {
            return;
        }

        $countryCode = self::getCountryCode($ip);
        if ($countryCode && in_array($countryCode, $blockedCountries, true)) {
            wp_die(
                esc_html__('Access from your country is not allowed.', 'aria-security-suite'),
                esc_html__('Access Blocked', 'aria-security-suite'),
                ['response' => 403]
            );
        }
    }

    private static function getCountryCode(string $ip): string
    {
        $cacheKey = 'ariasesu_geo_' . md5($ip);
        $cached = get_transient($cacheKey);
        if ($cached) {
            return (string) $cached;
        }

        // Use ip-api for geo lookup
        $url = 'http://ip-api.com/json/' . urlencode($ip) . '?fields=countryCode';
        $response = wp_remote_get($url, ['timeout' => 2]);

        if (is_wp_error($response)) {
            return '';
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (is_array($data) && isset($data['countryCode'])) {
            $code = strtoupper($data['countryCode']);
            set_transient($cacheKey, $code, 24 * HOUR_IN_SECONDS);
            return $code;
        }

        return '';
    }
}

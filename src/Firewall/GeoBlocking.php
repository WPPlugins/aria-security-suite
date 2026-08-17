<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

final class GeoBlocking
{
    public static function register(): void
    {
        if (Options::getGeoMode() === 'off') {
            return;
        }

        add_action('init', [self::class, 'interceptRequest'], 1);
    }

    public static function interceptRequest(): void
    {
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        if (IpAccessList::isAllowlisted()) {
            return;
        }

        $countries = Options::getGeoCountries();
        if ($countries === []) {
            return;
        }

        $ip = ClientIp::get();
        if ($ip === '127.0.0.1' || $ip === '::1') {
            return;
        }

        $countryCode = self::getCountryCode($ip);
        if ($countryCode === '') {
            return;
        }

        $mode = Options::getGeoMode();
        $listed = in_array($countryCode, $countries, true);
        $block = ($mode === 'block' && $listed) || ($mode === 'allow' && ! $listed);
        if (! $block) {
            return;
        }

        wp_die(
            esc_html__('Access from your country is not allowed.', 'aria-security-suite'),
            esc_html__('Access Blocked', 'aria-security-suite'),
            ['response' => 403]
        );
    }

    public static function getCountryCode(string $ip): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $fromHeader = RequestSanitizer::countryCode($_SERVER);
        if ($fromHeader !== '') {
            return $fromHeader;
        }
        if (function_exists('geoip_country_code_by_name')) {
            $code = @geoip_country_code_by_name($ip);
            if (is_string($code) && strlen($code) === 2) {
                return strtoupper($code);
            }
        }

        $cacheKey = 'ariasesu_geo_' . md5($ip);
        $cached = get_transient($cacheKey);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }

        $url = 'http://ip-api.com/json/' . rawurlencode($ip) . '?fields=countryCode';
        $response = wp_remote_get($url, ['timeout' => 2]);
        if (is_wp_error($response)) {
            return '';
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);
        if (is_array($data) && isset($data['countryCode'])) {
            $code = strtoupper((string) $data['countryCode']);
            set_transient($cacheKey, $code, DAY_IN_SECONDS);

            return $code;
        }

        return '';
    }
}

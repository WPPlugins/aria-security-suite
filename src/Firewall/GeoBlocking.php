<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

final class GeoBlocking
{
    public static function register(): void
    {
        if (Options::getGeoMode() !== 'off') {
            add_action('init', [self::class, 'interceptRequest'], 1);
        }
        if (Options::getGeoLoginCountries() !== []) {
            add_action('login_init', [self::class, 'interceptLogin'], 1);
            add_filter('authenticate', [self::class, 'filterLoginAuth'], 8, 3);
        }
    }

    public static function interceptLogin(): void
    {
        if (self::isLoginGeoBlocked()) {
            wp_die(
                esc_html__('Login is not permitted from your country.', 'aria-security-suite'),
                esc_html__('Login Restricted', 'aria-security-suite'),
                ['response' => 403]
            );
        }
    }

    /**
     * @param mixed $user
     * @return mixed
     */
    public static function filterLoginAuth($user, $username, $password)
    {
        unset($username, $password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if (self::isLoginGeoBlocked()) {
            return new \WP_Error('ariasesu_geo_login', __('Login is not permitted from your country.', 'aria-security-suite'));
        }

        return $user;
    }

    public static function isLoginGeoBlocked(): bool
    {
        $allowed = Options::getGeoLoginCountries();
        if ($allowed === [] || IpAccessList::isAllowlisted()) {
            return false;
        }
        $ip = ClientIp::get();
        if ($ip === '127.0.0.1' || $ip === '::1' || $ip === '0.0.0.0') {
            return false;
        }
        $country = self::getCountryCode($ip);
        if ($country === '') {
            return false;
        }
        if (! in_array($country, $allowed, true)) {
            RemoteLogger::log('geo_login_blocked', 'warning', 'Login blocked by Geo-Login restriction', [
                'ip' => $ip,
                'country' => $country,
            ]);

            return true;
        }

        return false;
    }

    public static function interceptRequest(): void
    {
        if ((defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }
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
            return $cached === 'NONE' ? '' : $cached;
        }

        $url = (string) apply_filters(
            'ariasesu_geo_lookup_url',
            'https://api.country.is/' . rawurlencode($ip),
            $ip
        );
        $response = wp_safe_remote_get($url, ['timeout' => 2, 'redirection' => 0]);
        if (is_wp_error($response)) {
            set_transient($cacheKey, 'NONE', 10 * MINUTE_IN_SECONDS);

            return '';
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);
        $rawCode = is_array($data) ? ($data['country'] ?? $data['countryCode'] ?? '') : '';
        if (is_string($rawCode) && $rawCode !== '') {
            $code = strtoupper($rawCode);
            if (preg_match('/^[A-Z]{2}$/', $code)) {
                set_transient($cacheKey, $code, DAY_IN_SECONDS);

                return $code;
            }
        }

        set_transient($cacheKey, 'NONE', 10 * MINUTE_IN_SECONDS);

        return '';
    }
}

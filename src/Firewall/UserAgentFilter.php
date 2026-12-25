<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Blocks requests whose User-Agent matches API-maintained bad signatures (cached).
 */
final class UserAgentFilter
{
    private const TRANSIENT_RULES = 'ariasesu_ua_bad_rules';

    public static function register(): void
    {
        // Hook at priority 2 so this runs after Plugin::boot() (which itself runs at plugins_loaded priority 1).
        add_action('plugins_loaded', [self::class, 'maybeBlock'], 2);
        add_action('login_init', [self::class, 'maybeBlock'], 0);
        add_action('ariasesu_cron_sync', [self::class, 'syncRules'], 12);
    }

    public static function maybeBlock(): void
    {
        if ((is_admin() && ! wp_doing_ajax()) || (defined('WP_CLI') && WP_CLI)) {
            return;
        }
        if (! Options::isConfigured() || ! Options::userAgentFilterEnabled()) {
            return;
        }
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $ua = RequestSanitizer::userAgent($_SERVER);
        if ($ua === '') {
            return;
        }
        $rules = get_transient(self::TRANSIENT_RULES);
        if (! is_array($rules)) {
            return;
        }
        $patterns = isset($rules['patterns']) && is_array($rules['patterns']) ? $rules['patterns'] : [];
        foreach ($patterns as $p) {
            if (! is_string($p) || $p === '') {
                continue;
            }
            if (stripos($ua, $p) !== false) {
                status_header(403);
                nocache_headers();
                echo esc_html__('Forbidden.', 'aria-security-suite');
                exit;
            }
        }
        $regexes = isset($rules['regex']) && is_array($rules['regex']) ? $rules['regex'] : [];
        foreach ($regexes as $rx) {
            if (! is_string($rx) || $rx === '') {
                continue;
            }
            if (@preg_match($rx, $ua) === 1) {
                status_header(403);
                nocache_headers();
                echo esc_html__('Forbidden.', 'aria-security-suite');
                exit;
            }
        }
    }

    public static function syncRules(): void
    {
        if (! Options::isConfigured() || ! Options::userAgentFilterEnabled()) {
            return;
        }
        $client = new Client();
        $res = $client->get('/v1/intel/bad-user-agents');
        if (! $res['ok'] || ! is_array($res['body'])) {
            return;
        }
        $out = [
            'patterns' => isset($res['body']['patterns']) && is_array($res['body']['patterns'])
                ? array_values(array_filter(array_map('strval', $res['body']['patterns'])))
                : [],
            'regex' => isset($res['body']['regex']) && is_array($res['body']['regex'])
                ? array_values(array_filter(array_map('strval', $res['body']['regex'])))
                : [],
        ];
        set_transient(self::TRANSIENT_RULES, $out, HOUR_IN_SECONDS);
    }
}

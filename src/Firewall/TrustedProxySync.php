<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

/**
 * Maintains trusted reverse proxy / CDN CIDRs (including optional Cloudflare IP range sync).
 */
final class TrustedProxySync
{
    private const CF_OPTION = 'ariasesu_cf_ip_ranges';
    private const CF_TS_OPTION = 'ariasesu_cf_ip_ranges_ts';

    public static function register(): void
    {
        add_action('ariasesu_cron_integrity', [self::class, 'maybeScheduledSync'], 25);
    }

    public static function maybeScheduledSync(): void
    {
        if (! Options::syncCloudflareIpsEnabled()) {
            return;
        }
        self::syncCloudflare();
    }

    /**
     * @return array{ok: bool, count: int, updated_at: int}
     */
    public static function syncCloudflare(): array
    {
        $urls = [
            'https://www.cloudflare.com/ips-v4',
            'https://www.cloudflare.com/ips-v6',
        ];
        $all = [];
        $ok = false;
        foreach ($urls as $url) {
            $res = wp_safe_remote_get($url, ['timeout' => 8, 'redirection' => 2]);
            if (is_wp_error($res) || (int) wp_remote_retrieve_response_code($res) !== 200) {
                continue;
            }
            $body = (string) wp_remote_retrieve_body($res);
            $parsed = IpMatcher::parseList($body);
            if ($parsed !== []) {
                $ok = true;
                $all = array_merge($all, $parsed);
            }
        }

        $all = array_values(array_unique($all));
        $now = time();
        if ($ok && $all !== []) {
            update_option(self::CF_OPTION, $all, false);
            update_option(self::CF_TS_OPTION, $now, false);
        }

        return [
            'ok' => $ok && $all !== [],
            'count' => count($all),
            'updated_at' => (int) get_option(self::CF_TS_OPTION, 0),
        ];
    }

    /**
     * @return list<string>
     */
    public static function getCloudflareCidrs(): array
    {
        $raw = get_option(self::CF_OPTION, []);

        return is_array($raw) ? array_values(array_map('strval', $raw)) : [];
    }

    /**
     * @return list<string>
     */
    public static function allTrustedCidrs(): array
    {
        $manual = Options::getTrustedProxyCidrs();
        if (Options::syncCloudflareIpsEnabled()) {
            return array_values(array_unique(array_merge($manual, self::getCloudflareCidrs())));
        }

        return $manual;
    }

    public static function isTrustedRemoteAddr(string $remoteAddr): bool
    {
        $cidrs = self::allTrustedCidrs();
        if ($cidrs === []) {
            // Fail closed when Cloudflare IP sync is enabled but ranges have not been synced yet.
            return ! Options::syncCloudflareIpsEnabled();
        }

        return IpMatcher::matches($remoteAddr, $cidrs);
    }
}

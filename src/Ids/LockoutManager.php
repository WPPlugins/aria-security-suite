<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Database\Tables;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

/**
 * Manages temporary bans, active rate-limit lockouts, and one-click unblock / permanent ban actions.
 */
final class LockoutManager
{
    private const TEMP_BANS_OPTION = 'ariasesu_temp_bans';

    public static function addTempBan(string $ip, int $durationSeconds, string $reason = 'rate_limit'): void
    {
        if (! IpMatcher::isValidIp($ip)) {
            return;
        }
        $bans = self::activeTempBans();
        $now = time();
        $bans[$ip] = [
            'ip' => $ip,
            'reason' => sanitize_key($reason),
            'created_at' => $now,
            'expires_at' => $now + max(60, $durationSeconds),
        ];
        if (count($bans) > 1000) {
            $bans = array_slice($bans, -1000, null, true);
        }
        update_option(self::TEMP_BANS_OPTION, $bans, false);
    }

    public static function isTempBanned(string $ip): bool
    {
        if (! IpMatcher::isValidIp($ip)) {
            return false;
        }
        $raw = get_option(self::TEMP_BANS_OPTION, []);
        if (! is_array($raw) || ! isset($raw[$ip]) || ! is_array($raw[$ip])) {
            return false;
        }
        $exp = (int) ($raw[$ip]['expires_at'] ?? 0);

        return $exp > time();
    }

    /**
     * @return array<string, array{ip: string, reason: string, created_at: int, expires_at: int}>
     */
    public static function activeTempBans(): array
    {
        $raw = get_option(self::TEMP_BANS_OPTION, []);
        if (! is_array($raw)) {
            return [];
        }
        $now = time();
        $active = [];
        $changed = false;
        foreach ($raw as $ip => $entry) {
            if (! is_array($entry) || (int) ($entry['expires_at'] ?? 0) <= $now) {
                $changed = true;
                continue;
            }
            $active[(string) $ip] = [
                'ip' => (string) ($entry['ip'] ?? $ip),
                'reason' => (string) ($entry['reason'] ?? 'temp_ban'),
                'created_at' => (int) ($entry['created_at'] ?? 0),
                'expires_at' => (int) ($entry['expires_at'] ?? 0),
            ];
        }
        if ($changed) {
            update_option(self::TEMP_BANS_OPTION, $active, false);
        }

        return $active;
    }

    /**
     * @return array{temp_bans: list<array<string, mixed>>, rate_buckets: list<array<string, mixed>>, blocklist: list<string>}
     */
    public static function overview(): array
    {
        global $wpdb;
        $windowCutoff = time() - 600;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT bucket, window_start, hits, risk_score FROM %i WHERE window_start >= %d AND hits >= 5 ORDER BY hits DESC LIMIT 100',
                Tables::rate(),
                $windowCutoff
            ),
            ARRAY_A
        );

        return [
            'temp_bans' => array_values(self::activeTempBans()),
            'rate_buckets' => is_array($rows) ? $rows : [],
            'blocklist' => Options::getIpBlocklist(),
        ];
    }

    public static function unblock(string $ip = '', string $bucket = ''): bool
    {
        $changed = false;
        if ($ip !== '') {
            $bans = self::activeTempBans();
            if (isset($bans[$ip])) {
                unset($bans[$ip]);
                update_option(self::TEMP_BANS_OPTION, $bans, false);
                $changed = true;
            }

            $blocklist = Options::getIpBlocklist();
            $filtered = array_values(array_filter($blocklist, static function (string $entry) use ($ip): bool {
                return $entry !== $ip;
            }));
            if (count($filtered) !== count($blocklist)) {
                Options::setIpBlocklist($filtered);
                $changed = true;
            }

            // Clear hashed rate buckets belonging to this IP.
            $hash = hash('sha256', $ip);
            foreach (['login_ip_', 'nf404_', 'rest_', 'comment_', 'lostpass_', 'xmlrpc_', 'woo_checkout_', 'woo_coupon_', 'nav_'] as $prefix) {
                RateLimiter::clearBucket($prefix . $hash);
            }
            $changed = true;
        }
        if ($bucket !== '') {
            RateLimiter::clearBucket($bucket);
            $changed = true;
        }
        if ($changed) {
            RemoteLogger::log('lockout_unblocked', 'info', 'Lockout cleared by admin', [
                'ip' => $ip,
                'bucket' => $bucket,
            ]);
        }

        return $changed;
    }

    public static function banPermanently(string $ip): bool
    {
        $parsed = IpMatcher::parseList($ip);
        if ($parsed === []) {
            return false;
        }
        $clean = $parsed[0];
        $list = Options::getIpBlocklist();
        $list[] = $clean;
        Options::setIpBlocklist(array_values(array_unique($list)));

        $bans = self::activeTempBans();
        if (isset($bans[$clean])) {
            unset($bans[$clean]);
            update_option(self::TEMP_BANS_OPTION, $bans, false);
        }
        do_action('ariasesu_ip_banned', $clean, 'manual_ban');

        return true;
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

final class BruteForceProtection
{
    public static function register(): void
    {
        add_filter('authenticate', [self::class, 'checkGlobalBan'], 5, 3);
        add_filter('authenticate', [self::class, 'rateLimitLogin'], 10, 3);
        add_action('wp_login_failed', [self::class, 'onLoginFailed'], 10, 2);
    }

    /**
     * @param mixed $user
     * @param string $username
     * @param string $password
     * @return mixed
     */
    public static function checkGlobalBan($user, $username, $password)
    {
        unset($username, $password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        $ip = ClientIp::get();
        if (IpAccessList::isAllowlisted($ip)) {
            return $user;
        }
        if (self::ipBanned($ip)) {
            return new \WP_Error('ariasesu_banned', __('Access denied.', 'aria-security-suite'));
        }

        return $user;
    }

    /**
     * @param mixed $user
     * @param string $username
     * @param string $password
     * @return mixed
     */
    public static function rateLimitLogin($user, $username, $password)
    {
        unset($password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if ($username === '' || $username === null) {
            return $user;
        }
        $ip = ClientIp::get();
        if (IpAccessList::isAllowlisted($ip)) {
            return $user;
        }
        $risk = self::intelRisk($ip);
        $userBucket = self::userBucket($ip, (string) $username);
        $ipBucket = self::ipBucket($ip);
        if (RateLimiter::isLimited($userBucket, $risk) || RateLimiter::isLimited($ipBucket, max($risk, 40))) {
            RemoteLogger::log('login_rate_limited', 'warning', 'Login rate limited', ['ip' => $ip]);

            return new \WP_Error('ariasesu_ratelimit', __('Too many attempts. Try again later.', 'aria-security-suite'));
        }

        return $user;
    }

    /**
     * @param string         $username
     * @param \WP_Error|null $error
     */
    public static function onLoginFailed(string $username, $error = null): void
    {
        // Do not re-count, re-log, or flood Cloudflare/API when already blocked by our own rate limiter or ban.
        if ($error instanceof \WP_Error && in_array($error->get_error_code(), ['ariasesu_ratelimit', 'ariasesu_banned'], true)) {
            return;
        }
        $ip = ClientIp::get();
        if (! IpAccessList::isAllowlisted($ip)) {
            $risk = self::intelRisk($ip);
            $userBucket = self::userBucket($ip, $username);
            $ipBucket = self::ipBucket($ip);
            RateLimiter::hit($userBucket, $risk);
            RateLimiter::hit($ipBucket, max($risk, 40));

            if (RateLimiter::isLimited($userBucket, $risk) || RateLimiter::isLimited($ipBucket, max($risk, 40))) {
                do_action('ariasesu_ip_banned', $ip, 'brute_force');
            }
        }

        RemoteLogger::log('login_failed', 'notice', 'Failed login', ['user' => $username, 'ip' => $ip]);
        if (Options::isConfigured()) {
            $client = new Client();
            $client->postJson('/v1/bans/report', [
                'ip' => $ip,
                'reason' => 'failed_login',
                'context' => ['user' => $username],
            ], 2, 0);
        }
        WebhookNotifier::maybeAlert('high', 'Brute force attempt', ['ip' => $ip, 'user' => $username]);
    }

    private static function userBucket(string $ip, string $username): string
    {
        return 'login_' . hash('sha256', $ip . '|' . strtolower($username));
    }

    private static function ipBucket(string $ip): string
    {
        return 'login_ip_' . hash('sha256', $ip);
    }

    private static function ipBanned(string $ip): bool
    {
        $list = get_option('ariasesu_global_bans', []);
        if (! is_array($list)) {
            return false;
        }
        $now = time();
        foreach ($list as $entry) {
            if (! is_array($entry)) {
                continue;
            }
            $expires = $entry['expires_at'] ?? null;
            if (is_numeric($expires) && (int) $expires > 0 && (int) $expires <= $now) {
                continue;
            }
            if (is_string($expires) && $expires !== '' && ! is_numeric($expires)) {
                $ts = strtotime($expires);
                if ($ts !== false && $ts <= $now) {
                    continue;
                }
            }
            $eip = (string) ($entry['ip'] ?? '');
            $cidr = (string) ($entry['cidr'] ?? '');
            if ($eip !== '' && IpMatcher::matches($ip, [$eip])) {
                return true;
            }
            if ($cidr !== '' && IpMatcher::ipInCidr($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    private static function intelRisk(string $ip): int
    {
        if (! Options::isConfigured()) {
            return 0;
        }
        $cacheKey = 'ariasesu_intel_' . md5($ip);
        $cached = get_transient($cacheKey);
        if (is_array($cached) && isset($cached['score'])) {
            return (int) $cached['score'];
        }
        $client = new Client();
        $res = $client->postJson('/v1/intel/ip', ['ip' => $ip], 2, 0);
        $score = 0;
        if (! $res['ok']) {
            $score = Options::getLoginIntelFailMode() === 'strict' ? 85 : 0;
        } elseif (is_array($res['body'])) {
            $score = (int) ($res['body']['score'] ?? 0);
            if (! empty($res['body']['is_vpn']) || ! empty($res['body']['is_proxy'])) {
                $score += 20;
            }
        }
        set_transient($cacheKey, ['score' => $score], 10 * MINUTE_IN_SECONDS);

        return min(100, $score);
    }
}

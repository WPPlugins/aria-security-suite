<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

final class BruteForceProtection
{
    public static function register(): void
    {
        add_filter('pre_authenticate', [self::class, 'preAuthBan'], 5, 3);
        add_filter('authenticate', [self::class, 'checkGlobalBan'], 5, 3);
        add_filter('authenticate', [self::class, 'rateLimitLogin'], 30, 3);
        add_action('wp_login_failed', [self::class, 'onLoginFailed']);
    }

    /**
     * @param mixed $user
     * @param string $username
     * @param string $password
     * @return mixed
     */
    public static function preAuthBan($user, $username, $password)
    {
        unset($username, $password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if (self::ipBanned(ClientIp::get())) {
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
    public static function checkGlobalBan($user, $username, $password)
    {
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if (self::ipBanned(ClientIp::get())) {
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
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if ($username === '' || $username === null) {
            return $user;
        }
        $ip = ClientIp::get();
        $risk = self::intelRisk($ip);
        $bucket = 'login_' . hash('sha256', $ip . '|' . strtolower((string) $username));
        if (RateLimiter::isLimited($bucket, $risk)) {
            RemoteLogger::log('login_rate_limited', 'warning', 'Login rate limited', ['ip' => $ip]);

            return new \WP_Error('ariasesu_ratelimit', __('Too many attempts. Try again later.', 'aria-security-suite'));
        }
        RateLimiter::hit($bucket, $risk);

        return $user;
    }

    public static function onLoginFailed(string $username): void
    {
        $ip = ClientIp::get();
        RemoteLogger::log('login_failed', 'notice', 'Failed login', ['user' => $username, 'ip' => $ip]);
        $client = new Client();
        if (Options::isConfigured()) {
            $client->postJson('/v1/bans/report', [
                'ip' => $ip,
                'reason' => 'failed_login',
                'context' => ['user' => $username],
            ]);
        }
        WebhookNotifier::maybeAlert('high', 'Brute force attempt', ['ip' => $ip, 'user' => $username]);
    }

    private static function ipBanned(string $ip): bool
    {
        $list = get_option('ariasesu_global_bans', []);
        if (! is_array($list)) {
            return false;
        }
        foreach ($list as $entry) {
            if (! is_array($entry)) {
                continue;
            }
            $eip = (string) ($entry['ip'] ?? '');
            $cidr = (string) ($entry['cidr'] ?? '');
            if ($eip !== '' && $eip === $ip) {
                return true;
            }
            if ($cidr !== '' && self::ipInCidr($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    private static function ipInCidr(string $ip, string $cidr): bool
    {
        if (strpos($cidr, '/') === false) {
            return false;
        }
        [$subnet, $mask] = explode('/', $cidr, 2);
        $mask = (int) $mask;
        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);
        if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
            return false;
        }
        $bytes = (int) floor($mask / 8);
        $bits = $mask % 8;
        for ($i = 0; $i < $bytes; $i++) {
            if ($ipBin[$i] !== $subBin[$i]) {
                return false;
            }
        }
        if ($bits === 0) {
            return true;
        }
        $maskByte = chr((0xFF << (8 - $bits)) & 0xFF);

        return ($ipBin[$bytes] & $maskByte) === ($subBin[$bytes] & $maskByte);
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
        $res = $client->postJson('/v1/intel/ip', ['ip' => $ip]);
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

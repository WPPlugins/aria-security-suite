<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ids\LockoutManager;
use AriaSecuritySuite\Ids\RateLimiter;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Detects 404 vulnerability scanners and automatically applies temporary IP bans.
 */
final class NotFoundMonitor
{
    private const PROBE_PATTERNS = [
        '/.env',
        'wp-config',
        'phpmyadmin',
        'adminer',
        '/.git',
        'phpunit',
        'eval-stdin',
        'shell.php',
        'alfa.php',
        'wso.php',
        '.sql',
        '.bak',
        '.tar.gz',
        'xmlrpc.php',
    ];

    public static function register(): void
    {
        add_action('template_redirect', [self::class, 'onTemplateRedirect'], 20);
    }

    public static function onTemplateRedirect(): void
    {
        if (! Options::notFoundMonitorEnabled() || ! is_404()) {
            return;
        }
        if (is_admin() || wp_doing_ajax() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }
        if (function_exists('is_user_logged_in') && is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        $ip = ClientIp::get();
        if ($ip === '' || $ip === '0.0.0.0' || IpAccessList::isAllowlisted($ip)) {
            return;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $path = strtolower(RequestSanitizer::requestPath($_SERVER));
        $weight = self::isSensitiveProbe($path) ? 3 : 1;
        $bucket = 'nf404_' . hash('sha256', $ip);

        $hits = 0;
        for ($i = 0; $i < $weight; $i++) {
            $hits = RateLimiter::hitRaw($bucket, 0);
        }

        $threshold = Options::getNotFoundThreshold();
        if ($hits >= $threshold) {
            $minutes = Options::getNotFoundBanMinutes();
            LockoutManager::addTempBan($ip, $minutes * MINUTE_IN_SECONDS, '404_burst');
            RemoteLogger::log('scanner_404', 'warning', 'IP temporarily banned for 404 scanner burst', [
                'ip' => $ip,
                'hits' => $hits,
                'last_path' => $path,
                'minutes' => $minutes,
            ]);
            WebhookNotifier::maybeAlert('high', '404 scanner burst banned', [
                'ip' => $ip,
                'hits' => $hits,
                'path' => $path,
            ]);
            do_action('ariasesu_ip_banned', $ip, '404_burst');
        }
    }

    public static function isSensitiveProbe(string $path): bool
    {
        $path = strtolower($path);
        foreach (self::PROBE_PATTERNS as $needle) {
            if (strpos($path, $needle) !== false) {
                return true;
            }
        }

        return false;
    }
}

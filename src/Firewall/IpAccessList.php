<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

/**
 * Manual IP allowlist / blocklist (CIDR supported).
 */
final class IpAccessList
{
    public static function register(): void
    {
        add_action('init', [self::class, 'enforce'], -10);
    }

    public static function isAllowlisted(?string $ip = null): bool
    {
        $ip = $ip ?? ClientIp::get();

        return IpMatcher::matches($ip, Options::getIpAllowlist());
    }

    public static function isBlocklisted(?string $ip = null): bool
    {
        $ip = $ip ?? ClientIp::get();

        return IpMatcher::matches($ip, Options::getIpBlocklist());
    }

    public static function enforce(): void
    {
        if (defined('WP_CLI') && WP_CLI) {
            return;
        }
        if (is_admin() && function_exists('is_user_logged_in') && is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        $ip = ClientIp::get();
        if (self::isAllowlisted($ip)) {
            return;
        }
        if (\AriaSecuritySuite\Ids\LockoutManager::isTempBanned($ip)) {
            RemoteLogger::log('ip_temp_ban', 'warning', 'Blocked by temporary ban', ['ip' => $ip]);
            self::deny();
        }
        if (! self::isBlocklisted($ip)) {
            return;
        }
        RemoteLogger::log('ip_blocklist', 'warning', 'Blocked by IP blocklist', ['ip' => $ip]);
        self::deny();
    }

    public static function deny(): void
    {
        status_header(403);
        nocache_headers();
        echo esc_html__('Forbidden.', 'aria-security-suite');
        exit;
    }
}

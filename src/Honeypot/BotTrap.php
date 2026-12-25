<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Honeypot;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Ids\LockoutManager;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

/**
 * Adds a disallowed trap URL to robots.txt. Legitimate crawlers obey robots.txt;
 * bad bots/scrapers that visit the trap path are automatically temporarily banned.
 */
final class BotTrap
{
    public static function register(): void
    {
        if (! Options::botTrapEnabled()) {
            return;
        }
        add_filter('robots_txt', [self::class, 'appendRobotsRule'], 99, 2);
        add_action('init', [self::class, 'checkTrapHit'], 2);
    }

    public static function appendRobotsRule(string $output, bool $public): string
    {
        unset($public);
        $slug = Options::getBotTrapSlug();

        return rtrim($output) . "\n\n# Aria Security Suite Bot Trap\nUser-agent: *\nDisallow: /" . $slug . "/\n";
    }

    public static function checkTrapHit(): void
    {
        if (is_admin() || (defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }
        if (function_exists('is_user_logged_in') && is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';
        $path = trim((string) (wp_parse_url($uri, PHP_URL_PATH) ?: ''), '/');
        $homePath = trim((string) (wp_parse_url(home_url('/'), PHP_URL_PATH) ?: ''), '/');
        $rel = $homePath !== '' && strpos($path, $homePath) === 0
            ? ltrim(substr($path, strlen($homePath)), '/')
            : $path;

        if ($rel !== Options::getBotTrapSlug()) {
            return;
        }

        $ip = ClientIp::get();
        if (IpAccessList::isAllowlisted($ip)) {
            return;
        }

        LockoutManager::addTempBan($ip, 6 * HOUR_IN_SECONDS, 'bot_trap');
        RemoteLogger::log('bot_trap', 'warning', 'Bad bot entered robots.txt trap and was banned', [
            'ip' => $ip,
            'path' => '/' . $rel,
        ]);
        WebhookNotifier::maybeAlert('high', 'Bad bot trapped via robots.txt', ['ip' => $ip]);
        do_action('ariasesu_ip_banned', $ip, 'bot_trap');
        IpAccessList::deny();
    }
}

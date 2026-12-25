<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

final class CloudflareIntegration
{
    public static function register(): void
    {
        add_action('ariasesu_ip_banned', [self::class, 'blockIpInCloudflare'], 10, 2);
    }

    public static function blockIpInCloudflare(string $ip, string $reason = ''): void
    {
        if (! Options::cloudflareIntegrationEnabled() || ! IpMatcher::isValidIp($ip)) {
            return;
        }

        $zoneId = trim(Options::getCloudflareZoneId());
        $apiToken = Options::getCloudflareApiToken();

        if ($zoneId === '' || $apiToken === '' || ! preg_match('/^[a-f0-9]{16,64}$/i', $zoneId)) {
            return;
        }

        $url = 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zoneId) . '/firewall/access_rules/rules';

        $note = $reason !== '' ? 'Blocked by Aria (' . sanitize_text_field($reason) . ')' : 'Blocked by Aria';
        $body = wp_json_encode([
            'mode' => 'block',
            'configuration' => [
                'target' => strpos($ip, ':') !== false ? 'ip6' : 'ip',
                'value' => $ip,
            ],
            'notes' => $note,
        ]);

        if (! $body) {
            return;
        }

        wp_safe_remote_post($url, [
            'headers' => [
                'Authorization' => 'Bearer ' . $apiToken,
                'Content-Type' => 'application/json',
            ],
            'body' => $body,
            'blocking' => false,
            'redirection' => 0,
        ]);
    }
}

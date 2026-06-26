<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

final class CloudflareIntegration
{
    public static function register(): void
    {
        add_action('ariasesu_ip_banned', [self::class, 'blockIpInCloudflare']);
    }

    public static function blockIpInCloudflare(string $ip): void
    {
        $enabled = (bool) get_option('ariasesu_cf_integration_enabled', false);
        $zoneId = get_option('ariasesu_cf_zone_id', '');
        $apiToken = get_option('ariasesu_cf_api_token', '');

        if (! $enabled || ! $zoneId || ! $apiToken) {
            return;
        }

        $url = "https://api.cloudflare.com/client/v4/zones/{$zoneId}/firewall/access_rules/rules";

        $body = wp_json_encode([
            'mode' => 'block',
            'configuration' => [
                'target' => strpos($ip, ':') !== false ? 'ip6' : 'ip',
                'value' => $ip,
            ],
            'notes' => 'Blocked by Aria',
        ]);

        if (! $body) {
            return;
        }

        wp_remote_post($url, [
            'headers' => [
                'Authorization' => 'Bearer ' . $apiToken,
                'Content-Type' => 'application/json',
            ],
            'body' => $body,
            'blocking' => false,
        ]);
    }
}

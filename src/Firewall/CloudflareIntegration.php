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
        add_action('ariasesu_ip_unblocked', [self::class, 'unblockIpInCloudflare'], 10, 1);
    }

    public static function blockIpInCloudflare(string $ip, string $reason = ''): void
    {
        if (! Options::cloudflareIntegrationEnabled()) {
            return;
        }
        $target = '';
        if (strpos($ip, '/') !== false) {
            $parsed = IpMatcher::parseList($ip);
            if ($parsed === []) {
                return;
            }
            $ip = $parsed[0];
            $parts = explode('/', $ip, 2);
            if (strpos($parts[0], ':') === false && in_array($parts[1] ?? '', ['16', '24'], true)) {
                $target = 'ip_range';
            } else {
                return;
            }
        } elseif (IpMatcher::isValidIp($ip)) {
            $target = strpos($ip, ':') !== false ? 'ip6' : 'ip';
        } else {
            return;
        }

        $dedupKey = 'ariasesu_cf_ban_' . hash('sha256', $ip);
        if (get_transient($dedupKey)) {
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
                'target' => $target,
                'value' => $ip,
            ],
            'notes' => $note,
        ]);

        if (! $body) {
            return;
        }

        set_transient($dedupKey, '1', DAY_IN_SECONDS);

        $res = wp_safe_remote_post($url, [
            'headers' => [
                'Authorization' => 'Bearer ' . $apiToken,
                'Content-Type' => 'application/json',
            ],
            'body' => $body,
            'timeout' => 3,
            'redirection' => 0,
        ]);
        if (! is_wp_error($res) && (int) wp_remote_retrieve_response_code($res) >= 200 && (int) wp_remote_retrieve_response_code($res) < 300) {
            $decoded = json_decode((string) wp_remote_retrieve_body($res), true);
            $ruleId = is_array($decoded) && isset($decoded['result']['id']) ? sanitize_text_field((string) $decoded['result']['id']) : '';
            if ($ruleId !== '') {
                set_transient($dedupKey, $ruleId, DAY_IN_SECONDS);
            }
        }
    }

    public static function unblockIpInCloudflare(string $ip): void
    {
        if (! Options::cloudflareIntegrationEnabled() || $ip === '') {
            return;
        }
        $dedupKey = 'ariasesu_cf_ban_' . hash('sha256', $ip);
        $ruleId = get_transient($dedupKey);
        delete_transient($dedupKey);
        if (! is_string($ruleId) || $ruleId === '' || $ruleId === '1') {
            return;
        }
        $zoneId = trim(Options::getCloudflareZoneId());
        $apiToken = Options::getCloudflareApiToken();
        if ($zoneId === '' || $apiToken === '' || ! preg_match('/^[a-f0-9]{16,64}$/i', $zoneId)) {
            return;
        }
        $url = 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zoneId) . '/firewall/access_rules/rules/' . rawurlencode($ruleId);
        wp_safe_remote_request($url, [
            'method' => 'DELETE',
            'headers' => [
                'Authorization' => 'Bearer ' . $apiToken,
                'Content-Type' => 'application/json',
            ],
            'timeout' => 3,
            'redirection' => 0,
        ]);
    }
}

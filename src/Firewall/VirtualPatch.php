<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

/**
 * Pulls optional virtual-patch rules from the Enterprise API and stores them locally.
 */
final class VirtualPatch
{
    public static function register(): void
    {
        add_action('ariasesu_cron_heartbeat', [self::class, 'refresh'], 20);
        add_action('ariasesu_cron_integrity', [self::class, 'refresh'], 20);
    }

    public static function refresh(): void
    {
        if (! Options::virtualPatchEnabled() || ! Options::isConfigured()) {
            return;
        }
        $client = new Client();
        $res = $client->get('/v1/virtual-patches');
        if (! $res['ok'] || ! is_array($res['body'])) {
            return;
        }
        $rules = $res['body']['rules'] ?? $res['body'];
        if (! is_array($rules)) {
            return;
        }
        $clean = [];
        foreach ($rules as $rule) {
            if (! is_array($rule)) {
                continue;
            }
            $type = isset($rule['type']) ? sanitize_key((string) $rule['type']) : '';
            $value = isset($rule['value']) ? sanitize_text_field((string) $rule['value']) : '';
            if ($value === '' || ! in_array($type, ['path_contains', 'query_contains', 'ua_contains'], true)) {
                continue;
            }
            $clean[] = [
                'id' => isset($rule['id']) ? sanitize_text_field((string) $rule['id']) : 'vp',
                'type' => $type,
                'value' => $value,
                'action' => isset($rule['action']) && $rule['action'] === 'challenge' ? 'challenge' : 'block',
            ];
        }
        Options::setVirtualPatches($clean);
    }
}

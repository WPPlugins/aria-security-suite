<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Sync;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

/**
 * Pushes security settings snapshot to the central API for multi-site sync (API applies to linked sites).
 */
final class SettingsSync
{
    /**
     * @return array{ok: bool, code: int, body: mixed, raw: string}
     */
    public static function pushToApi(): array
    {
        if (! Options::isConfigured()) {
            return ['ok' => false, 'code' => 0, 'body' => null, 'raw' => 'not_configured'];
        }
        $client = new Client();

        return $client->postJson('/v1/settings/sync', [
            'site_url' => home_url(),
            'settings' => Options::getSyncableSecuritySnapshot(),
        ]);
    }
}

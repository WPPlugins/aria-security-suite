<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Backup;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

/**
 * Off-site backup / restore requests via signed API (implementation on API side).
 */
final class BackupService
{
    public static function requestEncryptedBackup(string $scope = 'full'): array
    {
        if (! Options::isConfigured()) {
            return ['ok' => false, 'error' => 'not_configured'];
        }
        $client = new Client();

        return $client->postJson('/v1/backups/request', [
            'scope' => $scope,
            'site_url' => home_url(),
        ]);
    }

    public static function requestRestore(string $backupId): array
    {
        if (! Options::isConfigured()) {
            return ['ok' => false, 'error' => 'not_configured'];
        }
        $client = new Client();

        return $client->postJson('/v1/backups/restore', [
            'backup_id' => $backupId,
            'site_url' => home_url(),
        ]);
    }
}

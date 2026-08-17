<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Backup;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Crypto\Vault;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Settings\Options;

/**
 * Encrypted local snapshot of Aria settings and recent events.
 */
final class LocalBackup
{
    /**
     * @return array{ok: bool, path?: string, error?: string}
     */
    public static function create(): array
    {
        $dir = self::directory();
        if ($dir === '' || ! wp_mkdir_p($dir)) {
            return ['ok' => false, 'error' => 'mkdir'];
        }
        self::protect($dir);
        $payload = [
            'version' => defined('ARIASECU_VERSION') ? ARIASECU_VERSION : '',
            'site' => home_url(),
            'created_at' => time(),
            'settings' => Options::getSyncableSecuritySnapshot(),
            'events' => EventsRepository::recent(200),
        ];
        $json = wp_json_encode($payload);
        if (! is_string($json) || $json === '') {
            return ['ok' => false, 'error' => 'encode'];
        }
        try {
            $enc = Vault::encrypt($json);
        } catch (\Throwable $e) {
            return ['ok' => false, 'error' => 'encrypt'];
        }
        $name = 'aria-backup-' . gmdate('Ymd-His') . '.json.enc';
        $path = $dir . '/' . $name;
        if (@file_put_contents($path, $enc) === false) {
            return ['ok' => false, 'error' => 'write'];
        }

        return ['ok' => true, 'path' => $path];
    }

    /**
     * @return list<string>
     */
    public static function listFiles(): array
    {
        $dir = self::directory();
        if ($dir === '' || ! is_dir($dir)) {
            return [];
        }
        $files = glob($dir . '/aria-backup-*.json.enc') ?: [];
        rsort($files);

        return array_values($files);
    }

    public static function directory(): string
    {
        $uploads = wp_upload_dir();
        if (isset($uploads['error']) && $uploads['error'] !== false) {
            return '';
        }

        return wp_normalize_path(trailingslashit((string) $uploads['basedir']) . 'aria-security-backups');
    }

    private static function protect(string $dir): void
    {
        $ht = $dir . '/.htaccess';
        if (! file_exists($ht)) {
            @file_put_contents($ht, "Deny from all\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n");
        }
        $index = $dir . '/index.php';
        if (! file_exists($index)) {
            @file_put_contents($index, "<?php\n// Silence is golden.\n");
        }
    }
}

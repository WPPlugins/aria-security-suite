<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Backup;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Crypto\Vault;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Settings\SettingsTransfer;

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
            'settings' => SettingsTransfer::exportArray()['settings'] ?? [],
            'events' => EventsRepository::recentExcluding(200, 'traffic'),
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
        $suffix = bin2hex(random_bytes(8));
        $name = 'aria-backup-' . gmdate('Ymd-His') . '-' . $suffix . '.json.enc';
        $path = $dir . '/' . $name;
        if (@file_put_contents($path, $enc) === false) {
            return ['ok' => false, 'error' => 'write'];
        }
        self::pruneOld(10);

        return ['ok' => true, 'path' => $path];
    }

    public static function pruneOld(int $keep = 10): void
    {
        $files = self::listFiles();
        if (count($files) <= $keep) {
            return;
        }
        foreach (array_slice($files, $keep) as $old) {
            @unlink($old);
        }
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

    /**
     * @return list<array{name: string, size: int, created_at: int}>
     */
    public static function listDetailed(): array
    {
        $out = [];
        foreach (self::listFiles() as $path) {
            $out[] = [
                'name' => basename($path),
                'size' => (int) (@filesize($path) ?: 0),
                'created_at' => (int) (@filemtime($path) ?: 0),
            ];
        }

        return $out;
    }

    public static function delete(string $filename): bool
    {
        $resolved = self::resolveBackupFile($filename);
        if ($resolved === null) {
            return false;
        }

        return @unlink($resolved);
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function readDecrypted(string $filename): ?array
    {
        $resolved = self::resolveBackupFile($filename);
        if ($resolved === null) {
            return null;
        }
        $raw = @file_get_contents($resolved);
        if (! is_string($raw) || $raw === '') {
            return null;
        }
        try {
            $json = Vault::decrypt($raw);
            $decoded = json_decode($json, true);

            return is_array($decoded) ? $decoded : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    private static function resolveBackupFile(string $filename): ?string
    {
        $base = basename($filename);
        if (! preg_match('/^aria-backup-[0-9]{8}-[0-9]{6}(?:-[a-f0-9]{16})?\.json\.enc$/', $base)) {
            return null;
        }
        $dir = realpath(self::directory());
        $file = realpath(self::directory() . '/' . $base);
        if ($dir === false || $file === false || ! is_file($file)) {
            return null;
        }
        $normDir = trailingslashit(wp_normalize_path($dir));
        $normFile = wp_normalize_path($file);
        $inside = PHP_OS_FAMILY === 'Windows'
            ? stripos($normFile, $normDir) === 0
            : strpos($normFile, $normDir) === 0;

        return $inside ? $file : null;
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
            @file_put_contents(
                $ht,
                "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n"
            );
        }
        $wc = $dir . '/web.config';
        if (! file_exists($wc)) {
            @file_put_contents(
                $wc,
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><security><authorization><remove users=\"*\" roles=\"\" verbs=\"\" /><add accessType=\"Deny\" users=\"*\" /></authorization></security></system.webServer></configuration>\n"
            );
        }
        $index = $dir . '/index.php';
        if (! file_exists($index)) {
            @file_put_contents($index, "<?php\n// Silence is golden.\n");
        }
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;

/**
 * Moves suspicious files out of the web root execution path.
 */
final class Quarantine
{
    /**
     * @return array<string, array{original: string, stored: string, time: int}>
     */
    public static function all(): array
    {
        $rows = get_option('ariasesu_quarantine', []);

        return is_array($rows) ? $rows : [];
    }

    public static function quarantineFile(string $absolutePath, string $reason = 'malware'): bool
    {
        $absolutePath = wp_normalize_path($absolutePath);
        if (! is_readable($absolutePath) || ! is_file($absolutePath)) {
            return false;
        }
        $pluginDir = wp_normalize_path(ARIASECU_PLUGIN_DIR);
        if (strpos($absolutePath, $pluginDir) === 0) {
            return false;
        }
        $dir = self::directory();
        if ($dir === '' || ! wp_mkdir_p($dir)) {
            return false;
        }
        self::protectDirectory($dir);
        $id = hash('sha256', $absolutePath . '|' . microtime(true));
        $dest = $dir . '/' . $id . '.txt';
        if (! @rename($absolutePath, $dest)) {
            if (! @copy($absolutePath, $dest)) {
                return false;
            }
            @unlink($absolutePath);
        }
        $rows = self::all();
        $rows[$id] = [
            'original' => $absolutePath,
            'stored' => $dest,
            'time' => time(),
            'reason' => $reason,
        ];
        update_option('ariasesu_quarantine', $rows, false);
        RemoteLogger::log('quarantine', 'warning', 'File quarantined', [
            'path' => $absolutePath,
            'reason' => $reason,
        ]);

        return true;
    }

    public static function restore(string $id): bool
    {
        $rows = self::all();
        if (! isset($rows[$id]) || ! is_array($rows[$id])) {
            return false;
        }
        $original = (string) $rows[$id]['original'];
        $stored = (string) $rows[$id]['stored'];
        if (! is_readable($stored)) {
            return false;
        }
        $parent = dirname($original);
        if (! is_dir($parent) && ! wp_mkdir_p($parent)) {
            return false;
        }
        if (! @rename($stored, $original) && ! @copy($stored, $original)) {
            return false;
        }
        unset($rows[$id]);
        update_option('ariasesu_quarantine', $rows, false);
        RemoteLogger::log('quarantine_restore', 'notice', 'File restored from quarantine', [
            'path' => $original,
        ]);

        return true;
    }

    public static function directory(): string
    {
        $uploads = wp_upload_dir();
        if (isset($uploads['error']) && $uploads['error'] !== false) {
            return '';
        }

        return wp_normalize_path(trailingslashit((string) $uploads['basedir']) . 'aria-quarantine');
    }

    private static function protectDirectory(string $dir): void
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

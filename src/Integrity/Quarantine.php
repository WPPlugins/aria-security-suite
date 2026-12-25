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
        $realTarget = realpath($absolutePath);
        if ($realTarget === false || ! is_readable($realTarget) || ! is_file($realTarget)) {
            return false;
        }
        $normTarget = wp_normalize_path($realTarget);
        $realPlugin = realpath(ARIASECU_PLUGIN_DIR);
        $realContent = realpath(WP_CONTENT_DIR);
        if ($realContent === false) {
            return false;
        }
        $normContent = trailingslashit(wp_normalize_path($realContent));
        $normPlugin = $realPlugin !== false ? trailingslashit(wp_normalize_path($realPlugin)) : trailingslashit(wp_normalize_path(ARIASECU_PLUGIN_DIR));

        // Only allow quarantining files inside wp-content, and never quarantine Aria itself.
        if (! self::pathStartsWith($normTarget, $normContent) || self::pathStartsWith($normTarget, $normPlugin)) {
            return false;
        }

        $dir = self::directory();
        if ($dir === '' || ! wp_mkdir_p($dir)) {
            return false;
        }
        self::protectDirectory($dir);
        $id = hash('sha256', $normTarget . '|' . bin2hex(random_bytes(16)));
        $dest = $dir . '/' . $id . '.txt';
        if (! @rename($realTarget, $dest)) {
            if (! @copy($realTarget, $dest)) {
                return false;
            }
            if (! @unlink($realTarget)) {
                @unlink($dest);

                return false;
            }
        }
        $rows = self::all();
        $rows[$id] = [
            'original' => $normTarget,
            'stored' => $dest,
            'time' => time(),
            'reason' => $reason,
        ];
        update_option('ariasesu_quarantine', $rows, false);
        RemoteLogger::log('quarantine', 'warning', 'File quarantined', [
            'path' => $normTarget,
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
        $original = wp_normalize_path((string) ($rows[$id]['original'] ?? ''));
        $stored = (string) ($rows[$id]['stored'] ?? '');
        $realStored = realpath($stored);
        $realQuarantineDir = realpath(self::directory());
        $realContent = realpath(WP_CONTENT_DIR);
        if ($realStored === false || $realQuarantineDir === false || $realContent === false || ! is_readable($realStored)) {
            return false;
        }
        if (! self::pathStartsWith(wp_normalize_path($realStored), trailingslashit(wp_normalize_path($realQuarantineDir)))) {
            return false;
        }
        if ($original === '' || strpos($original, '..') !== false) {
            return false;
        }
        $normContent = trailingslashit(wp_normalize_path($realContent));
        if (! self::pathStartsWith($original, $normContent)) {
            return false;
        }
        $parent = dirname($original);
        if (! is_dir($parent) && ! wp_mkdir_p($parent)) {
            return false;
        }
        $realParent = realpath($parent);
        if ($realParent === false || ! self::pathStartsWith(trailingslashit(wp_normalize_path($realParent)), $normContent)) {
            return false;
        }
        if (! @rename($realStored, $original)) {
            if (! @copy($realStored, $original)) {
                return false;
            }
            @unlink($realStored);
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

    private static function pathStartsWith(string $path, string $prefix): bool
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return stripos($path, $prefix) === 0;
        }

        return strpos($path, $prefix) === 0;
    }

    private static function protectDirectory(string $dir): void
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

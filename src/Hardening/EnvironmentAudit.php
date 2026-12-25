<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Hardening;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

/**
 * Audits server environment, PHP flags, WordPress debug settings, and sensitive file permissions.
 */
final class EnvironmentAudit
{
    /**
     * @return list<array{id: string, label: string, status: string, detail: string}>
     */
    public static function run(): array
    {
        $checks = [];

        // 1. HTTPS / TLS
        $checks[] = [
            'id' => 'https',
            'label' => __('HTTPS / TLS', 'aria-security-suite'),
            'status' => is_ssl() ? 'ok' : 'warn',
            'detail' => is_ssl()
                ? __('Site is served over HTTPS.', 'aria-security-suite')
                : __('Site is not using HTTPS on this request.', 'aria-security-suite'),
        ];

        // 2. PHP Version
        $phpOk = version_compare(PHP_VERSION, '8.2', '>=');
        $checks[] = [
            'id' => 'php_version',
            'label' => __('PHP Version', 'aria-security-suite'),
            'status' => $phpOk ? 'ok' : 'warn',
            'detail' => sprintf('PHP %s', PHP_VERSION),
        ];

        // 3. WP_DEBUG_DISPLAY
        $debugDisplay = defined('WP_DEBUG') && WP_DEBUG && (! defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY);
        $checks[] = [
            'id' => 'wp_debug_display',
            'label' => __('WP_DEBUG_DISPLAY', 'aria-security-suite'),
            'status' => $debugDisplay ? 'warn' : 'ok',
            'detail' => $debugDisplay
                ? __('PHP errors may be displayed publicly. Set WP_DEBUG_DISPLAY to false in production.', 'aria-security-suite')
                : __('Public error display is off.', 'aria-security-suite'),
        ];

        // 4. expose_php
        $expose = filter_var(ini_get('expose_php'), FILTER_VALIDATE_BOOLEAN);
        $checks[] = [
            'id' => 'expose_php',
            'label' => __('PHP expose_php', 'aria-security-suite'),
            'status' => $expose ? 'warn' : 'ok',
            'detail' => $expose
                ? __('X-Powered-By PHP header is enabled in php.ini.', 'aria-security-suite')
                : __('PHP version header is hidden.', 'aria-security-suite'),
        ];

        // 5. DISALLOW_FILE_EDIT
        $noEdit = (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT) || Options::hardeningFileEditorEnabled();
        $checks[] = [
            'id' => 'file_edit',
            'label' => __('Theme & Plugin File Editor', 'aria-security-suite'),
            'status' => $noEdit ? 'ok' : 'warn',
            'detail' => $noEdit
                ? __('File editing in wp-admin is disabled.', 'aria-security-suite')
                : __('Enable DISALLOW_FILE_EDIT to block in-dashboard PHP editing.', 'aria-security-suite'),
        ];

        // 6. Database table prefix
        global $wpdb;
        $prefix = isset($wpdb->prefix) ? (string) $wpdb->prefix : 'wp_';
        $prefixOk = $prefix !== '' && $prefix !== 'wp_';
        $checks[] = [
            'id' => 'db_prefix',
            'label' => __('Database Table Prefix', 'aria-security-suite'),
            'status' => $prefixOk ? 'ok' : 'warn',
            'detail' => $prefixOk
                ? sprintf(__('Custom prefix (%s) is in use.', 'aria-security-suite'), $prefix)
                : __('Default prefix (wp_) is in use.', 'aria-security-suite'),
        ];

        // 7. wp-config.php permissions
        $wpConfig = ABSPATH . 'wp-config.php';
        if (! is_file($wpConfig) && is_file(dirname(ABSPATH) . '/wp-config.php')) {
            $wpConfig = dirname(ABSPATH) . '/wp-config.php';
        }
        $checks[] = self::checkFilePermission('wp_config_perms', __('wp-config.php Permissions', 'aria-security-suite'), $wpConfig, 0640);

        // 8. .htaccess permissions
        $htaccess = ABSPATH . '.htaccess';
        if (is_file($htaccess)) {
            $checks[] = self::checkFilePermission('htaccess_perms', __('.htaccess Permissions', 'aria-security-suite'), $htaccess, 0644);
        }

        // 9. Uploads directory index.php / PHP blocker
        $uploadDir = wp_get_upload_dir();
        $uploadsIndex = (! isset($uploadDir['error']) || $uploadDir['error'] === false)
            ? trailingslashit((string) $uploadDir['basedir']) . 'index.php'
            : '';
        $uploadsProtected = ($uploadsIndex !== '' && is_file($uploadsIndex)) || Options::blockPhpUploadsEnabled();
        $checks[] = [
            'id' => 'uploads_protection',
            'label' => __('Uploads Directory Protection', 'aria-security-suite'),
            'status' => $uploadsProtected ? 'ok' : 'warn',
            'detail' => $uploadsProtected
                ? __('Uploads directory has index/PHP execution protection.', 'aria-security-suite')
                : __('Enable PHP execution blocker in uploads to prevent directory browsing and shell execution.', 'aria-security-suite'),
        ];

        return $checks;
    }

    /**
     * @return array{id: string, label: string, status: string, detail: string}
     */
    private static function checkFilePermission(string $id, string $label, string $path, int $recommendedMax): array
    {
        if (! is_file($path)) {
            return [
                'id' => $id,
                'label' => $label,
                'status' => 'neutral',
                'detail' => __('File not found at standard location.', 'aria-security-suite'),
            ];
        }
        if (PHP_OS_FAMILY === 'Windows') {
            return [
                'id' => $id,
                'label' => $label,
                'status' => 'ok',
                'detail' => __('Windows ACL environment (POSIX mode check skipped).', 'aria-security-suite'),
            ];
        }
        $perms = @fileperms($path);
        if ($perms === false) {
            return [
                'id' => $id,
                'label' => $label,
                'status' => 'neutral',
                'detail' => __('Could not read file permissions.', 'aria-security-suite'),
            ];
        }
        $mode = $perms & 0777;
        $worldReadable = ($mode & 0004) !== 0;
        $worldWritable = ($mode & 0002) !== 0;
        $groupWritable = ($mode & 0020) !== 0;
        $ok = ! $worldWritable && ! $groupWritable && ($recommendedMax > 0640 || ! $worldReadable);

        return [
            'id' => $id,
            'label' => $label,
            'status' => $ok ? 'ok' : 'warn',
            'detail' => sprintf(
                /* translators: 1: current octal permissions, 2: recommended octal permissions */
                __('Current mode: %1$04o (recommended: %2$04o or stricter).', 'aria-security-suite'),
                $mode,
                $recommendedMax
            ),
        ];
    }
}

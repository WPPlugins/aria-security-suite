<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

final class PhpExecutionBlocker
{
    private const MARKER_START = '# BEGIN Aria Security Suite PHP Blocker';
    private const MARKER_END = '# END Aria Security Suite PHP Blocker';

    public static function register(): void
    {
        add_action('add_option_ariasesu_block_php_uploads', [self::class, 'onOptionChange'], 10, 0);
        add_action('update_option_ariasesu_block_php_uploads', [self::class, 'onOptionChange'], 10, 0);
        add_action('admin_init', [self::class, 'maybeEnforceOnceDaily'], 40);
    }

    public static function onOptionChange(): void
    {
        delete_transient('ariasesu_php_blocker_checked');
        self::enforceProtection();
    }

    public static function maybeEnforceOnceDaily(): void
    {
        if (wp_doing_ajax() || wp_doing_cron() || ! current_user_can('manage_options')) {
            return;
        }
        if (get_transient('ariasesu_php_blocker_checked')) {
            return;
        }
        self::enforceProtection();
        set_transient('ariasesu_php_blocker_checked', '1', DAY_IN_SECONDS);
    }

    public static function enforceProtection(): void
    {
        $enabled = (bool) get_option('ariasesu_block_php_uploads', false);

        $uploadDir = wp_get_upload_dir();
        if (isset($uploadDir['error']) && $uploadDir['error'] !== false) {
            return;
        }

        $baseDir = $uploadDir['basedir'];
        $htaccessPath = $baseDir . '/.htaccess';
        $webconfigPath = $baseDir . '/web.config';

        if (! $enabled) {
            self::removeManagedRules($htaccessPath, $webconfigPath);

            return;
        }

        $block = self::MARKER_START . "\n"
            . "<FilesMatch \"\\.(?i:php[0-9]?|phtml|phar|pht|phps|shtml)(?:\\.|$)\">\n"
            . "  <IfModule mod_authz_core.c>\n"
            . "    Require all denied\n"
            . "  </IfModule>\n"
            . "  <IfModule !mod_authz_core.c>\n"
            . "    Order allow,deny\n"
            . "    Deny from all\n"
            . "  </IfModule>\n"
            . "</FilesMatch>\n"
            . self::MARKER_END . "\n";

        if (! file_exists($htaccessPath)) {
            @file_put_contents($htaccessPath, $block, LOCK_EX);
        } else {
            $existing = @file_get_contents($htaccessPath);
            if (is_string($existing) && strpos($existing, self::MARKER_START) === false) {
                @file_put_contents($htaccessPath, rtrim($existing) . "\n\n" . $block, LOCK_EX);
            }
        }

        if (! file_exists($webconfigPath)) {
            $content = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
                . "<!-- Aria Security Suite PHP Blocker -->\n"
                . '<configuration>' . "\n"
                . '  <system.webServer>' . "\n"
                . '    <handlers>' . "\n"
                . '      <clear />' . "\n"
                . '      <add name="StaticFile" path="*" verb="*" modules="StaticFileModule,DefaultDocumentModule,DirectoryListingModule" resourceType="Either" requireAccess="Read" />' . "\n"
                . '    </handlers>' . "\n"
                . '  </system.webServer>' . "\n"
                . '</configuration>';
            @file_put_contents($webconfigPath, $content);
        }
    }

    private static function removeManagedRules(string $htaccessPath, string $webconfigPath): void
    {
        if (file_exists($htaccessPath)) {
            $existing = @file_get_contents($htaccessPath);
            if (is_string($existing) && strpos($existing, self::MARKER_START) !== false) {
                $pattern = '/' . preg_quote(self::MARKER_START, '/') . '.*?' . preg_quote(self::MARKER_END, '/') . '\r?\n?/s';
                $cleaned = trim((string) preg_replace($pattern, '', $existing));
                if ($cleaned === '') {
                    @unlink($htaccessPath);
                } else {
                    @file_put_contents($htaccessPath, $cleaned . "\n");
                }
            }
        }

        if (file_exists($webconfigPath)) {
            $existing = @file_get_contents($webconfigPath);
            if (is_string($existing) && strpos($existing, '<!-- Aria Security Suite PHP Blocker -->') !== false) {
                @unlink($webconfigPath);
            }
        }
    }
}

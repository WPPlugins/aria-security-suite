<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

final class PhpExecutionBlocker
{
    public static function register(): void
    {
        add_action('admin_init', [self::class, 'enforceProtection']);
    }

    public static function enforceProtection(): void
    {
        if (! (bool) get_option('ariasesu_block_php_uploads', false)) {
            return;
        }

        $uploadDir = wp_get_upload_dir();
        if (isset($uploadDir['error']) && $uploadDir['error'] !== false) {
            return;
        }

        $baseDir = $uploadDir['basedir'];

        $htaccessPath = $baseDir . '/.htaccess';
        if (! file_exists($htaccessPath)) {
            $content = "<Files *.php>\nDeny from all\n</Files>\n";
            @file_put_contents($htaccessPath, $content);
        }

        $webconfigPath = $baseDir . '/web.config';
        if (! file_exists($webconfigPath)) {
            $content = '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
            $content .= '<configuration>' . "\n";
            $content .= '  <system.webServer>' . "\n";
            $content .= '    <handlers>' . "\n";
            $content .= '      <clear />' . "\n";
            $content .= '      <add name="StaticFile" path="*" verb="*" modules="StaticFileModule,DefaultDocumentModule,DirectoryListingModule" resourceType="Either" requireAccess="Read" />' . "\n";
            $content .= '    </handlers>' . "\n";
            $content .= '  </system.webServer>' . "\n";
            $content .= '</configuration>';
            @file_put_contents($webconfigPath, $content);
        }
    }
}

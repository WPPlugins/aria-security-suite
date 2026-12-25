<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Inspects uploaded files for double extensions, MIME spoofing, embedded PHP, and dangerous SVG/XML payloads.
 */
final class UploadScanner
{
    private const DANGEROUS_EXTS = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar',
        'pht', 'shtml', 'cgi', 'pl', 'py', 'sh', 'exe', 'bat', 'cmd',
        'com', 'scr', 'dll', 'jsp', 'asp', 'aspx', 'htaccess', 'htpasswd',
    ];

    public static function register(): void
    {
        add_filter('wp_handle_upload_prefilter', [self::class, 'inspectUpload'], 5);
    }

    /**
     * @param array<string, mixed> $file
     * @return array<string, mixed>
     */
    public static function inspectUpload(array $file): array
    {
        if (! Options::uploadScannerEnabled()) {
            return $file;
        }
        $name = isset($file['name']) ? (string) $file['name'] : '';
        $tmp = isset($file['tmp_name']) ? (string) $file['tmp_name'] : '';
        $reason = self::validateFile($name, $tmp);
        if ($reason !== null) {
            RemoteLogger::log('upload_blocked', 'warning', 'Malicious upload blocked', [
                'filename' => sanitize_file_name($name),
                'reason' => $reason,
                'ip' => ClientIp::get(),
                'user_id' => function_exists('get_current_user_id') ? get_current_user_id() : 0,
            ]);
            $file['error'] = sprintf(
                /* translators: %s: security block reason */
                __('Upload blocked by Aria Security Suite (%s).', 'aria-security-suite'),
                $reason
            );
        }

        return $file;
    }

    public static function validateFile(string $filename, string $tmpPath): ?string
    {
        $base = strtolower(basename($filename));
        if ($base === '' || strpos($base, "\0") !== false) {
            return 'invalid_filename';
        }
        if (strpos($base, '.htaccess') !== false || strpos($base, '.user.ini') !== false) {
            return 'forbidden_config_file';
        }

        // Detect dangerous extensions anywhere in a double-extension filename (e.g. shell.php.jpg).
        $parts = explode('.', $base);
        if (count($parts) >= 2) {
            array_shift($parts);
            foreach ($parts as $ext) {
                if (in_array($ext, self::DANGEROUS_EXTS, true)) {
                    return 'dangerous_extension';
                }
            }
        }

        if ($tmpPath === '' || ! is_file($tmpPath)) {
            return null;
        }

        $sample = @file_get_contents($tmpPath, false, null, 0, 524288);
        if (! is_string($sample) || $sample === '') {
            return null;
        }

        // Verify actual MIME type via fileinfo when available.
        if (class_exists('\finfo')) {
            $finfo = new \finfo(FILEINFO_MIME_TYPE);
            $mime = (string) @$finfo->buffer($sample);
            $blockedMimes = [
                'text/x-php',
                'application/x-php',
                'application/x-httpd-php',
                'application/x-executable',
                'application/x-dosexec',
                'application/x-sh',
                'application/x-shellscript',
            ];
            if (in_array(strtolower($mime), $blockedMimes, true)) {
                return 'executable_mime';
            }
        }

        // Detect embedded PHP tags inside images, PDFs, or text files.
        if (preg_match('/<\?(php|=)|\<\s*script[^>]+language\s*=\s*[\'"]?php/i', $sample)) {
            return 'embedded_php_tag';
        }

        // Inspect SVG / XML uploads for XSS & XXE vectors.
        $lastExt = count($parts) > 0 ? end($parts) : '';
        if ($lastExt === 'svg' || $lastExt === 'svgz' || $lastExt === 'xml' || stripos($sample, '<svg') !== false) {
            if (
                preg_match('/<\s*script\b/i', $sample)
                || preg_match('/\bon[a-z]+\s*=/i', $sample)
                || preg_match('/javascript\s*:/i', $sample)
                || preg_match('/<\s*foreignObject\b/i', $sample)
                || preg_match('/<!\s*ENTITY\b/i', $sample)
            ) {
                return 'unsafe_svg_xml';
            }
        }

        return null;
    }
}

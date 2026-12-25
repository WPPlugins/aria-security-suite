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
        add_filter('wp_handle_sideload_prefilter', [self::class, 'inspectUpload'], 5);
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
        $fileSize = @filesize($tmpPath);
        $tail = '';
        if (is_int($fileSize) && $fileSize > 524288) {
            $tailOffset = max(524288, $fileSize - 131072);
            $tailRead = @file_get_contents($tmpPath, false, null, $tailOffset, 131072);
            if (is_string($tailRead)) {
                $tail = $tailRead;
            }
        }
        $scanBuf = $tail !== '' ? ($sample . "\n" . $tail) : $sample;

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
        if (preg_match('/<\?(php|=)|\<\s*script[^>]+language\s*=\s*[\'"]?php/i', $scanBuf)) {
            return 'embedded_php_tag';
        }

        // Inspect SVG / SVGZ / XML uploads for XSS & XXE vectors.
        $lastExt = count($parts) > 0 ? end($parts) : '';
        $svgText = $scanBuf;
        if ($lastExt === 'svgz' && function_exists('gzdecode')) {
            $decoded = @gzdecode($sample, 1048576);
            if (is_string($decoded) && $decoded !== '') {
                $svgText = $decoded;
                if (preg_match('/<\?(php|=)/i', $svgText)) {
                    return 'embedded_php_tag';
                }
            }
        }
        if ($lastExt === 'svg' || $lastExt === 'svgz' || $lastExt === 'xml' || stripos($svgText, '<svg') !== false) {
            if (
                preg_match('/<\s*script\b/i', $svgText)
                || preg_match('/\bon[a-z]+\s*=/i', $svgText)
                || preg_match('/javascript\s*:/i', $svgText)
                || preg_match('/<\s*foreignObject\b/i', $svgText)
                || preg_match('/<!\s*ENTITY\b/i', $svgText)
            ) {
                return 'unsafe_svg_xml';
            }
        }

        return null;
    }
}

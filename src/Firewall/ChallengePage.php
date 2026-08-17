<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

/**
 * Lightweight JS challenge before a hard block.
 */
final class ChallengePage
{
    private const COOKIE = 'ariasesu_ch';

    public static function hasPassed(): bool
    {
        $expected = self::token();
        $got = isset($_COOKIE[self::COOKIE]) ? sanitize_text_field((string) wp_unslash($_COOKIE[self::COOKIE])) : '';

        return $got !== '' && hash_equals($expected, $got);
    }

    public static function renderAndExit(): void
    {
        $token = self::token();
        $name = self::COOKIE;
        status_header(429);
        nocache_headers();
        header('Content-Type: text/html; charset=utf-8');
        $title = esc_html__('Security check', 'aria-security-suite');
        $msg = esc_html__('Please wait while we verify your browser.', 'aria-security-suite');
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
        echo '<title>' . $title . '</title></head><body>';
        echo '<p>' . $msg . '</p>';
        echo '<script>';
        echo 'document.cookie=' . wp_json_encode($name . '=' . $token . '; Path=/; SameSite=Lax; Max-Age=3600') . ';';
        echo 'window.location.reload();';
        echo '</script>';
        echo '<noscript><p>' . esc_html__('JavaScript is required to continue.', 'aria-security-suite') . '</p></noscript>';
        echo '</body></html>';
        exit;
    }

    private static function token(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $ua = RequestSanitizer::userAgent($server);
        $raw = ClientIp::get() . '|' . substr($ua, 0, 80) . '|' . gmdate('Y-m-d') . '|' . Options::getLoginSecret();

        return hash_hmac('sha256', $raw, Options::getLoginSecret());
    }
}

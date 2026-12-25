<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Headers;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

/**
 * CSP and related HTTP headers (front-end).
 */
final class SecurityHeaders
{
    public static function register(): void
    {
        add_action('send_headers', [self::class, 'send'], 1);
        add_action('login_init', [self::class, 'send'], 1);
    }

    public static function send(): void
    {
        if (is_admin() || headers_sent()) {
            return;
        }
        $xfo = self::singleLine(Options::getXFrameOptions());
        if ($xfo !== '' && strcasecmp($xfo, 'off') !== 0) {
            header('X-Frame-Options: ' . $xfo, true);
        }
        if (Options::nosniffHeaderEnabled()) {
            header('X-Content-Type-Options: nosniff', true);
        }
        $csp = self::singleLine(Options::getCspHeader());
        if ($csp !== '') {
            if (Options::cspReportOnlyEnabled()) {
                if (stripos($csp, 'report-uri') === false) {
                    $csp = rtrim($csp, "; \t") . '; report-uri ' . CspReports::endpointUrl();
                }
                header('Content-Security-Policy-Report-Only: ' . $csp, true);
            } else {
                header('Content-Security-Policy: ' . $csp, true);
            }
        }
        if (Options::hstsEnabled() && is_ssl()) {
            header('Strict-Transport-Security: max-age=' . Options::getHstsMaxAge() . '; includeSubDomains', true);
        }
        $referrer = self::singleLine(Options::getReferrerPolicy());
        if ($referrer !== '' && strcasecmp($referrer, 'off') !== 0) {
            header('Referrer-Policy: ' . $referrer, true);
        }
        $permissions = self::singleLine(Options::getPermissionsPolicy());
        if ($permissions !== '') {
            header('Permissions-Policy: ' . $permissions, true);
        }
        if (apply_filters('ariasesu_send_coop_header', true)) {
            header('Cross-Origin-Opener-Policy: same-origin-allow-popups', true);
        }
    }

    private static function singleLine(string $value): string
    {
        return trim((string) preg_replace('/[\r\n]+/', ' ', $value));
    }
}

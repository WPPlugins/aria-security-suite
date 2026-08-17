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
    }

    public static function send(): void
    {
        if (is_admin()) {
            return;
        }
        $xfo = Options::getXFrameOptions();
        if ($xfo !== '' && strcasecmp($xfo, 'off') !== 0) {
            header('X-Frame-Options: ' . $xfo, true);
        }
        if (Options::nosniffHeaderEnabled()) {
            header('X-Content-Type-Options: nosniff', true);
        }
        $csp = Options::getCspHeader();
        if ($csp !== '') {
            header('Content-Security-Policy: ' . $csp, false);
        }
        if (Options::hstsEnabled() && is_ssl()) {
            header('Strict-Transport-Security: max-age=' . Options::getHstsMaxAge() . '; includeSubDomains', true);
        }
        $referrer = Options::getReferrerPolicy();
        if ($referrer !== '' && strcasecmp($referrer, 'off') !== 0) {
            header('Referrer-Policy: ' . $referrer, true);
        }
        $permissions = Options::getPermissionsPolicy();
        if ($permissions !== '') {
            header('Permissions-Policy: ' . $permissions, true);
        }
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups', false);
    }
}

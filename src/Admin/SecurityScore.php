<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

final class SecurityScore
{
    /**
     * @return array{score: int, max_score: int, grade: string, recommendations: array<string>}
     */
    public static function calculate(): array
    {
        $score = 0;
        $recommendations = [];

        if (Options::localWafEnabled()) {
            $score += 12;
        } else {
            $recommendations[] = __('Enable the local WAF.', 'aria-security-suite');
        }

        if (Options::hideLoginEnabled()) {
            $score += 10;
        } else {
            $recommendations[] = __('Hide the default login URL.', 'aria-security-suite');
        }

        if (in_array(Options::getXmlrpcMode(), ['disabled', 'pingback'], true) || Options::xmlrpcDisabled()) {
            $score += 8;
        } else {
            $recommendations[] = __('Disable or restrict XML-RPC.', 'aria-security-suite');
        }

        if (Options::honeypotLoginEnabled() && Options::formHoneypotEnabled()) {
            $score += 8;
        } else {
            $recommendations[] = __('Enable login and form honeypots.', 'aria-security-suite');
        }

        $isHttps = is_ssl()
            || (function_exists('wp_is_using_https') && wp_is_using_https())
            || strpos((string) home_url(), 'https://') === 0;

        if ((Options::isConfigured() && (bool) get_option('ariasesu_2fa_enabled', false)) || self::anyTotpEnrolled()) {
            $score += 10;
        } else {
            $recommendations[] = __('Enroll an administrator in TOTP 2FA.', 'aria-security-suite');
        }

        if (Options::scannerEnabled()) {
            $score += 8;
        } else {
            $recommendations[] = __('Enable the malware scanner.', 'aria-security-suite');
        }

        if (Options::checksumEnabled()) {
            $score += 6;
        } else {
            $recommendations[] = __('Enable official checksum verification.', 'aria-security-suite');
        }

        $xfo = Options::getXFrameOptions();
        if ($xfo !== '' && strcasecmp($xfo, 'off') !== 0 && Options::nosniffHeaderEnabled()) {
            $score += 6;
        } else {
            $recommendations[] = __('Configure security headers.', 'aria-security-suite');
        }

        if (Options::hstsEnabled() && $isHttps) {
            $score += 6;
        } else {
            $recommendations[] = __('Enable HSTS on HTTPS.', 'aria-security-suite');
        }

        if (Options::hardeningFileEditorEnabled() || (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT)) {
            $score += 6;
        } else {
            $recommendations[] = __('Disable the theme/plugin file editor.', 'aria-security-suite');
        }

        if (Options::hardeningUserEnumEnabled()) {
            $score += 6;
        } else {
            $recommendations[] = __('Block user enumeration.', 'aria-security-suite');
        }

        if (Options::auditLogEnabled()) {
            $score += 4;
        } else {
            $recommendations[] = __('Turn on the admin audit log.', 'aria-security-suite');
        }

        if ($isHttps) {
            $score += 6;
        } else {
            $recommendations[] = __('Serve the site over HTTPS.', 'aria-security-suite');
        }

        if (Options::isConfigured()) {
            $score += 4;
        }

        if (! Options::uploadScannerEnabled()) {
            $recommendations[] = __('Enable the upload security scanner.', 'aria-security-suite');
        }
        if (defined('WP_DEBUG') && WP_DEBUG && (! defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY)) {
            $recommendations[] = __('Disable WP_DEBUG_DISPLAY on production sites.', 'aria-security-suite');
        }

        $score = min(100, $score);
        $grade = 'F';
        if ($score >= 90) {
            $grade = 'A';
        } elseif ($score >= 80) {
            $grade = 'B';
        } elseif ($score >= 70) {
            $grade = 'C';
        } elseif ($score >= 60) {
            $grade = 'D';
        }

        return [
            'score' => $score,
            'max_score' => 100,
            'grade' => $grade,
            'recommendations' => $recommendations,
        ];
    }

    private static function anyTotpEnrolled(): bool
    {
        $users = get_users([
            'role' => 'administrator',
            'number' => 10,
            'fields' => 'ID',
            'meta_key' => 'ariasesu_totp_enabled',
            'meta_value' => '1',
        ]);

        return $users !== [];
    }
}

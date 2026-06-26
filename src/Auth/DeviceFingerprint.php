<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

final class DeviceFingerprint
{
    public static function register(): void
    {
        add_action('wp_login', [self::class, 'onLogin'], 10, 2);
        add_action('admin_init', [self::class, 'checkAdminDevice'], 1);
    }

    public static function onLogin(string $user_login, \WP_User $user): void
    {
        if (! Options::deviceFingerprintEnabled()) {
            return;
        }
        if (! user_can($user, 'manage_options')) {
            return;
        }
        $fp = self::computeFingerprint();
        update_user_meta($user->ID, 'ariasesu_device_fp', $fp);
    }

    public static function checkAdminDevice(): void
    {
        if (! Options::deviceFingerprintEnabled()) {
            return;
        }
        if (! is_user_logged_in()) {
            return;
        }
        $user = wp_get_current_user();
        if (! user_can($user, 'manage_options')) {
            return;
        }
        $stored = get_user_meta($user->ID, 'ariasesu_device_fp', true);
        if (! is_string($stored) || $stored === '') {
            return;
        }
        $current = self::computeFingerprint();
        if (! hash_equals($stored, $current)) {
            RemoteLogger::log('device_mismatch', 'warning', 'Admin session fingerprint mismatch', [
                'user_id' => $user->ID,
                'ip' => ClientIp::get(),
            ]);
            wp_logout();
            wp_safe_redirect(wp_login_url());
            exit;
        }
    }

    private static function computeFingerprint(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $ua = RequestSanitizer::userAgent($server);
        $al = RequestSanitizer::serverString($server, 'HTTP_ACCEPT_LANGUAGE');

        return hash('sha256', $ua . '|' . $al);
    }
}

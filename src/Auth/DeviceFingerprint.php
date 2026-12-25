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
        add_action('set_logged_in_cookie', [self::class, 'onSetLoggedInCookie'], 10, 6);
        add_action('wp_login', [self::class, 'onLogin'], 10, 2);
        add_action('admin_init', [self::class, 'checkAdminDevice'], 1);
    }

    /**
     * Capture the newly issued session token directly when WordPress sets the login cookie,
     * since $_COOKIE[LOGGED_IN_COOKIE] is not yet populated during wp_login.
     *
     * @param string $loggedInCookie
     * @param int    $expire
     * @param int    $expiration
     * @param int    $userId
     * @param string $scheme
     * @param string $token
     */
    public static function onSetLoggedInCookie($loggedInCookie, $expire, $expiration, $userId, $scheme = '', $token = ''): void
    {
        unset($loggedInCookie, $expire, $expiration, $scheme);
        if (! Options::deviceFingerprintEnabled() || ! is_string($token) || $token === '') {
            return;
        }
        $user = get_userdata((int) $userId);
        if (! $user instanceof \WP_User || ! user_can($user, 'manage_options')) {
            return;
        }
        self::storeForSession($user->ID, hash('sha256', $token));
    }

    public static function onLogin(string $user_login, \WP_User $user): void
    {
        unset($user_login);
        if (! Options::deviceFingerprintEnabled()) {
            return;
        }
        if (! user_can($user, 'manage_options')) {
            return;
        }
        $token = wp_get_session_token();
        if (! is_string($token) || $token === '') {
            return;
        }
        self::storeForSession($user->ID, hash('sha256', $token));
    }

    private static function storeForSession(int $userId, string $sessionKey): void
    {
        $fp = self::computeFingerprint();
        $stored = get_user_meta($userId, 'ariasesu_device_fp', true);
        $map = is_array($stored) ? $stored : [];
        $map[$sessionKey] = $fp;
        if (count($map) > 10) {
            $map = array_slice($map, -10, null, true);
        }
        update_user_meta($userId, 'ariasesu_device_fp', $map);
    }

    public static function checkAdminDevice(): void
    {
        if (! Options::deviceFingerprintEnabled()) {
            return;
        }
        if (! is_user_logged_in() || wp_doing_ajax() || wp_doing_cron()) {
            return;
        }
        $user = wp_get_current_user();
        if (! user_can($user, 'manage_options')) {
            return;
        }
        $stored = get_user_meta($user->ID, 'ariasesu_device_fp', true);
        $expected = '';
        if (is_array($stored)) {
            $sessionKey = self::sessionKey();
            if ($sessionKey !== '' && isset($stored[$sessionKey]) && is_string($stored[$sessionKey])) {
                $expected = $stored[$sessionKey];
            }
        } elseif (is_string($stored) && $stored !== '') {
            $expected = $stored;
        }
        if ($expected === '') {
            return;
        }
        $current = self::computeFingerprint();
        if (! hash_equals($expected, $current)) {
            RemoteLogger::log('device_mismatch', 'warning', 'Admin session fingerprint mismatch', [
                'user_id' => $user->ID,
                'ip' => ClientIp::get(),
            ]);
            wp_logout();
            wp_safe_redirect(wp_login_url());
            exit;
        }
    }

    private static function sessionKey(): string
    {
        $token = wp_get_session_token();
        if (is_string($token) && $token !== '') {
            return hash('sha256', $token);
        }

        return 'default';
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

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

/**
 * Emails the account owner when a new device or country is seen.
 */
final class LoginAlerts
{
    public static function register(): void
    {
        add_action('wp_login', [self::class, 'onLogin'], 20, 2);
    }

    public static function onLogin(string $userLogin, \WP_User $user): void
    {
        unset($userLogin);
        if (! Options::loginAlertsEnabled()) {
            return;
        }
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $server = $_SERVER;
        $ip = ClientIp::get();
        $ua = RequestSanitizer::userAgent($server);
        $country = RequestSanitizer::countryCode($server);
        $netHint = $country !== '' ? $country : self::ipPrefix($ip);
        $fp = hash('sha256', $ua . '|' . $netHint);
        $prev = get_user_meta($user->ID, 'ariasesu_last_login_fp', true);
        update_user_meta($user->ID, 'ariasesu_last_login_fp', $fp);
        update_user_meta($user->ID, 'ariasesu_last_login_ip', $ip);
        if (! is_string($prev) || $prev === '' || hash_equals($prev, $fp)) {
            return;
        }
        RemoteLogger::log('login_new_device', 'notice', 'Login from a new device', [
            'user_id' => $user->ID,
            'ip' => $ip,
            'country' => $country,
        ]);
        $email = (string) $user->user_email;
        if (! is_email($email)) {
            return;
        }
        $subject = sprintf(
            /* translators: %s: site name */
            __('[%s] New sign-in to your account', 'aria-security-suite'),
            wp_specialchars_decode((string) get_option('blogname'), ENT_QUOTES)
        );
        $body = sprintf(
            /* translators: 1: login, 2: IP, 3: country, 4: user agent */
            __("A new device signed in as %1\$s.\n\nIP: %2\$s\nCountry: %3\$s\nBrowser: %4\$s\n\nIf this was not you, change your password and review sessions in Aria Security Suite.", 'aria-security-suite'),
            $user->user_login,
            $ip,
            $country !== '' ? $country : __('Unknown', 'aria-security-suite'),
            $ua
        );
        wp_mail($email, $subject, $body);
    }

    private static function ipPrefix(string $ip): string
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return $ip;
        }
        if (strlen($bin) === 4) {
            $masked = substr($bin, 0, 3) . "\x00";

            return (string) (@inet_ntop($masked) ?: $ip);
        }
        if (strlen($bin) === 16) {
            $masked = substr($bin, 0, 6) . str_repeat("\x00", 10);

            return (string) (@inet_ntop($masked) ?: $ip);
        }

        return $ip;
    }
}

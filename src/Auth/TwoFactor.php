<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Crypto\Vault;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\IpMatcher;

final class TwoFactor
{
    public static function register(): void
    {
        add_filter('wp_authenticate_user', [self::class, 'verifyChallenge'], 999, 2);
        add_action('login_form', [self::class, 'renderOtpField']);
        add_action('admin_init', [self::class, 'enforceEnrollment']);
        add_filter('authenticate', [self::class, 'restrictAdminIp'], 40, 3);
    }

    /**
     * @param \WP_User|\WP_Error $user
     */
    public static function verifyChallenge($user, string $password)
    {
        unset($password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if (! ($user instanceof \WP_User)) {
            return $user;
        }

        if (self::userHasTotp($user)) {
            return self::verifyTotp($user);
        }

        if (self::mustEnroll($user)) {
            return $user;
        }

        if (! Options::isConfigured()) {
            return $user;
        }
        if (! user_can($user, 'manage_options')) {
            return $user;
        }
        if (! get_user_meta($user->ID, 'ariasesu_2fa_enabled', true)) {
            return $user;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $code = isset($_POST['ariasesu_otp']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_otp'])) : '';
        $challengeId = (string) get_user_meta($user->ID, 'ariasesu_2fa_challenge', true);

        if ($challengeId === '') {
            $client = new Client();
            $send = $client->postJson('/v1/2fa/send', [
                'user_id' => $user->ID,
                'channel' => 'email',
            ]);
            if ($send['ok'] && is_array($send['body']) && ! empty($send['body']['challenge_id'])) {
                update_user_meta($user->ID, 'ariasesu_2fa_challenge', (string) $send['body']['challenge_id']);
            }

            return new \WP_Error('ariasesu_2fa', __('Enter the verification code that was sent to you.', 'aria-security-suite'));
        }

        if ($code === '') {
            return new \WP_Error('ariasesu_2fa', __('Verification code required.', 'aria-security-suite'));
        }

        $client = new Client();
        $verify = $client->postJson('/v1/2fa/verify', [
            'challenge_id' => $challengeId,
            'code' => $code,
        ]);
        $ok = $verify['ok'] && is_array($verify['body']) && ! empty($verify['body']['valid']);
        if (! $ok) {
            return new \WP_Error('ariasesu_2fa', __('Invalid verification code.', 'aria-security-suite'));
        }
        delete_user_meta($user->ID, 'ariasesu_2fa_challenge');

        return $user;
    }

    /**
     * @param mixed $user
     * @return mixed
     */
    public static function restrictAdminIp($user, $username, $password)
    {
        unset($username, $password);
        if ($user instanceof \WP_Error || ! ($user instanceof \WP_User)) {
            return $user;
        }
        $list = Options::getAdminIpAllowlist();
        if ($list === [] || ! user_can($user, 'manage_options')) {
            return $user;
        }
        $ip = \AriaSecuritySuite\Ip\ClientIp::get();
        if (IpMatcher::matches($ip, $list)) {
            return $user;
        }

        return new \WP_Error('ariasesu_admin_ip', __('Administrator sign-in is not allowed from this IP.', 'aria-security-suite'));
    }

    public static function enforceEnrollment(): void
    {
        if (! is_user_logged_in()) {
            return;
        }
        $user = wp_get_current_user();
        if (! self::mustEnroll($user) || self::userHasTotp($user)) {
            return;
        }
        if (defined('IS_PROFILE_PAGE') && IS_PROFILE_PAGE) {
            return;
        }
        global $pagenow;
        if (in_array($pagenow, ['profile.php', 'user-edit.php'], true)) {
            return;
        }
        wp_safe_redirect(admin_url('profile.php?ariasesu_totp=1'));
        exit;
    }

    public static function renderOtpField(): void
    {
        echo '<p><label for="ariasesu_otp">' . esc_html__('2FA / Authenticator code', 'aria-security-suite') . '</label>';
        echo '<input type="text" name="ariasesu_otp" id="ariasesu_otp" class="input" value="" autocomplete="one-time-code" /></p>';
    }

    public static function userHasTotp(\WP_User $user): bool
    {
        return self::secretFor($user) !== '' && (bool) get_user_meta($user->ID, 'ariasesu_totp_enabled', true);
    }

    public static function secretFor(\WP_User $user): string
    {
        $raw = get_user_meta($user->ID, 'ariasesu_totp_secret', true);
        if (! is_string($raw) || $raw === '') {
            return '';
        }
        try {
            $dec = Vault::decrypt($raw);
            if (is_string($dec) && $dec !== '') {
                return $dec;
            }
        } catch (\Throwable $e) {
            // Legacy plaintext secrets remain usable.
        }
        $plain = strtoupper(preg_replace('/\s+/', '', $raw) ?? '');

        return preg_match('/^[A-Z2-7]+$/', $plain) ? $plain : '';
    }

    public static function mustEnroll(\WP_User $user): bool
    {
        $roles = Options::getTotpForceRoles();
        if ($roles === []) {
            return false;
        }
        foreach ($roles as $role) {
            if (in_array($role, (array) $user->roles, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return \WP_User|\WP_Error
     */
    private static function verifyTotp(\WP_User $user)
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $code = isset($_POST['ariasesu_otp']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_otp'])) : '';
        if ($code === '') {
            return new \WP_Error('ariasesu_2fa', __('Authenticator code required.', 'aria-security-suite'));
        }
        $secret = self::secretFor($user);
        if (Totp::verify($secret, $code)) {
            return $user;
        }
        $backups = get_user_meta($user->ID, 'ariasesu_totp_backups', true);
        if (is_array($backups)) {
            foreach ($backups as $i => $hash) {
                if (is_string($hash) && wp_check_password($code, $hash)) {
                    unset($backups[$i]);
                    update_user_meta($user->ID, 'ariasesu_totp_backups', array_values($backups));

                    return $user;
                }
            }
        }

        return new \WP_Error('ariasesu_2fa', __('Invalid authenticator code.', 'aria-security-suite'));
    }
}

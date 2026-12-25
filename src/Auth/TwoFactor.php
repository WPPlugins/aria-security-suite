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
        // Run after WordPress core password verification (priority 20) so wrong passwords cannot
        // enumerate 2FA status, trigger API emails, burn TOTP steps, or consume backup codes.
        add_filter('authenticate', [self::class, 'verifyChallenge'], 30, 3);
        add_action('login_form', [self::class, 'renderOtpField']);
        add_action('admin_init', [self::class, 'enforceEnrollment']);
        add_filter('rest_authentication_errors', [self::class, 'enforceEnrollmentRest'], 99);
        add_filter('authenticate', [self::class, 'restrictAdminIp'], 40, 3);
    }

    /**
     * @param \WP_User|\WP_Error|null $user
     * @param mixed                   $username
     * @param mixed                   $password
     * @return \WP_User|\WP_Error|null
     */
    public static function verifyChallenge($user, $username = '', $password = '')
    {
        unset($username, $password);
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if (! ($user instanceof \WP_User)) {
            return $user;
        }

        if (self::userHasTotp($user)) {
            return self::verifyTotp($user);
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
        $storedChallenge = get_user_meta($user->ID, 'ariasesu_2fa_challenge', true);
        $challengeId = '';
        $challengeTs = 0;
        if (is_array($storedChallenge)) {
            $challengeId = (string) ($storedChallenge['id'] ?? '');
            $challengeTs = (int) ($storedChallenge['ts'] ?? 0);
        } elseif (is_string($storedChallenge) && $storedChallenge !== '') {
            $challengeId = $storedChallenge;
            $challengeTs = 0;
        }

        // Expire stale challenges after 10 minutes so admins are never permanently locked out.
        if ($challengeId !== '' && ($challengeTs === 0 || (time() - $challengeTs) > 600)) {
            delete_user_meta($user->ID, 'ariasesu_2fa_challenge');
            $challengeId = '';
        }

        if ($challengeId === '' || $code === '') {
            if ($challengeId === '') {
                $client = new Client();
                $send = $client->postJson('/v1/2fa/send', [
                    'user_id' => $user->ID,
                    'channel' => 'email',
                ]);
                if (! $send['ok'] || ! is_array($send['body']) || empty($send['body']['challenge_id'])) {
                    return new \WP_Error('ariasesu_2fa', __('Could not send verification code. Please try again shortly.', 'aria-security-suite'));
                }
                update_user_meta($user->ID, 'ariasesu_2fa_challenge', [
                    'id' => (string) $send['body']['challenge_id'],
                    'ts' => time(),
                ]);

                return new \WP_Error('ariasesu_2fa', __('Enter the verification code that was sent to you.', 'aria-security-suite'));
            }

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
        if (! is_user_logged_in() || wp_doing_ajax() || wp_doing_cron()) {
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
        if ($pagenow === 'profile.php') {
            return;
        }
        wp_safe_redirect(admin_url('profile.php?ariasesu_totp=1'));
        exit;
    }

    /**
     * @param \WP_Error|null|true $result
     * @return \WP_Error|null|true
     */
    public static function enforceEnrollmentRest($result)
    {
        if (is_wp_error($result) || ! is_user_logged_in()) {
            return $result;
        }
        $user = wp_get_current_user();
        if (self::mustEnroll($user) && ! self::userHasTotp($user)) {
            $route = '';
            if (isset($GLOBALS['wp']) && $GLOBALS['wp'] instanceof \WP && ! empty($GLOBALS['wp']->query_vars['rest_route'])) {
                $route = (string) $GLOBALS['wp']->query_vars['rest_route'];
            } elseif (isset($_SERVER['REQUEST_URI'])) {
                $route = sanitize_text_field((string) wp_unslash($_SERVER['REQUEST_URI']));
            }
            if (strpos($route, '/aria-security-suite/v1/webauthn/') !== false) {
                return $result;
            }
            return new \WP_Error(
                'ariasesu_totp_enroll_required',
                __('Two-factor authentication enrollment is required before using the REST API.', 'aria-security-suite'),
                ['status' => 403]
            );
        }

        return $result;
    }

    public static function renderOtpField(): void
    {
        echo '<p><label for="ariasesu_otp">' . esc_html__('2FA / Authenticator code', 'aria-security-suite') . '</label>';
        echo '<input type="text" name="ariasesu_otp" id="ariasesu_otp" class="input" value="" autocomplete="one-time-code" /></p>';
    }

    public static function userHasTotp(\WP_User $user): bool
    {
        return (bool) get_user_meta($user->ID, 'ariasesu_totp_enabled', true);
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
        if ($secret !== '') {
            $step = Totp::verifyWithStep($secret, $code);
            if ($step !== null) {
                $lastStep = (int) get_user_meta($user->ID, 'ariasesu_totp_last_step', true);
                if ($step <= $lastStep) {
                    return new \WP_Error('ariasesu_2fa', __('This authenticator code has already been used. Wait for the next code.', 'aria-security-suite'));
                }
                update_user_meta($user->ID, 'ariasesu_totp_last_step', $step);

                return $user;
            }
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

        if ($secret === '') {
            return new \WP_Error('ariasesu_2fa', __('Two-factor secret could not be decrypted. Use a backup code or contact an administrator.', 'aria-security-suite'));
        }

        return new \WP_Error('ariasesu_2fa', __('Invalid authenticator code.', 'aria-security-suite'));
    }
}

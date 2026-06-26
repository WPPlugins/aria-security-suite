<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Settings\Options;

final class TwoFactor
{
    public static function register(): void
    {
        add_filter('wp_authenticate_user', [self::class, 'verifyChallenge'], 999, 2);
        add_action('login_form', [self::class, 'renderOtpField']);
    }

    /**
     * @param \WP_User|\WP_Error $user
     */
    public static function verifyChallenge($user, string $password)
    {
        if ($user instanceof \WP_Error) {
            return $user;
        }
        if (! Options::isConfigured() || ! ($user instanceof \WP_User)) {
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

    public static function renderOtpField(): void
    {
        echo '<p><label for="ariasesu_otp">' . esc_html__('2FA Code', 'aria-security-suite') . '</label>';
        echo '<input type="text" name="ariasesu_otp" id="ariasesu_otp" class="input" value="" autocomplete="one-time-code" /></p>';
    }
}

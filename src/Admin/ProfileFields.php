<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Auth\Totp;
use AriaSecuritySuite\Auth\TwoFactor;
use AriaSecuritySuite\Crypto\Vault;

final class ProfileFields
{
    public static function register(): void
    {
        add_action('show_user_profile', [self::class, 'render']);
        add_action('edit_user_profile', [self::class, 'render']);
        add_action('personal_options_update', [self::class, 'save']);
        add_action('edit_user_profile_update', [self::class, 'save']);
    }

    public static function render(\WP_User $user): void
    {
        if (! current_user_can('edit_user', $user->ID)) {
            return;
        }
        $apiOn = (bool) get_user_meta($user->ID, 'ariasesu_2fa_enabled', true);
        $totpOn = TwoFactor::userHasTotp($user);
        $pending = (string) get_user_meta($user->ID, 'ariasesu_totp_pending', true);
        wp_nonce_field('ariasesu_2fa_profile', 'ariasesu_2fa_nonce');
        echo '<h2>' . esc_html__('Aria two-factor authentication', 'aria-security-suite') . '</h2>';
        echo '<table class="form-table" role="presentation">';

        echo '<tr><th scope="row">' . esc_html__('Authenticator app (TOTP)', 'aria-security-suite') . '</th><td>';
        if ($totpOn) {
            echo '<p>' . esc_html__('TOTP is active on this account.', 'aria-security-suite') . '</p>';
            echo '<label><input type="checkbox" name="ariasesu_totp_disable" value="1" /> ';
            echo esc_html__('Disable TOTP', 'aria-security-suite') . '</label>';
        } else {
            if ($pending === '') {
                echo '<label><input type="checkbox" name="ariasesu_totp_start" value="1" /> ';
                echo esc_html__('Generate a new authenticator secret', 'aria-security-suite') . '</label>';
            } else {
                $uri = Totp::provisioningUri($pending, $user->user_login, wp_parse_url(home_url(), PHP_URL_HOST) ?: 'WordPress');
                echo '<p><code>' . esc_html($pending) . '</code></p>';
                echo '<p class="description">' . esc_html__('Add this secret to your authenticator app, then enter a code to confirm.', 'aria-security-suite') . '</p>';
                echo '<p><input type="text" name="ariasesu_totp_confirm" class="regular-text" autocomplete="one-time-code" placeholder="123456" /></p>';
                echo '<p><a href="' . esc_url($uri) . '">' . esc_html__('Open otpauth URI', 'aria-security-suite') . '</a></p>';
            }
        }
        echo '</td></tr>';

        if (user_can($user, 'manage_options')) {
            echo '<tr><th scope="row">' . esc_html__('API email 2FA', 'aria-security-suite') . '</th><td>';
            echo '<label><input type="checkbox" name="ariasesu_2fa_enabled" value="1" ' . checked($apiOn, true, false) . ' /> ';
            echo esc_html__('Require a second factor via the Enterprise API after password (optional).', 'aria-security-suite') . '</label>';
            echo '</td></tr>';
        }
        echo '</table>';

        $once = get_user_meta($user->ID, 'ariasesu_totp_backup_once', true);
        if (is_array($once) && $once !== []) {
            echo '<div class="notice notice-warning"><p><strong>' . esc_html__('Store these backup codes now. They will not be shown again.', 'aria-security-suite') . '</strong></p><p><code>';
            echo esc_html(implode('  ', $once));
            echo '</code></p></div>';
            delete_user_meta($user->ID, 'ariasesu_totp_backup_once');
        }
    }

    public static function save(int $userId): void
    {
        if (! isset($_POST['ariasesu_2fa_nonce']) || ! wp_verify_nonce(sanitize_text_field((string) wp_unslash($_POST['ariasesu_2fa_nonce'])), 'ariasesu_2fa_profile')) {
            return;
        }
        if (! current_user_can('edit_user', $userId)) {
            return;
        }

        if (! empty($_POST['ariasesu_totp_start'])) {
            update_user_meta($userId, 'ariasesu_totp_pending', Totp::generateSecret());
        }

        if (! empty($_POST['ariasesu_totp_disable'])) {
            delete_user_meta($userId, 'ariasesu_totp_secret');
            delete_user_meta($userId, 'ariasesu_totp_enabled');
            delete_user_meta($userId, 'ariasesu_totp_pending');
            delete_user_meta($userId, 'ariasesu_totp_backups');
        }

        $confirm = isset($_POST['ariasesu_totp_confirm']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_totp_confirm'])) : '';
        $pending = (string) get_user_meta($userId, 'ariasesu_totp_pending', true);
        if ($confirm !== '' && $pending !== '' && Totp::verify($pending, $confirm)) {
            try {
                $stored = Vault::encrypt($pending);
            } catch (\Throwable $e) {
                $stored = $pending;
            }
            update_user_meta($userId, 'ariasesu_totp_secret', $stored);
            update_user_meta($userId, 'ariasesu_totp_enabled', '1');
            delete_user_meta($userId, 'ariasesu_totp_pending');
            $codes = Totp::generateBackupCodes();
            $hashes = [];
            foreach ($codes as $code) {
                $hashes[] = wp_hash_password($code);
            }
            update_user_meta($userId, 'ariasesu_totp_backups', $hashes);
            update_user_meta($userId, 'ariasesu_totp_backup_once', $codes);
        }

        if (user_can($userId, 'manage_options')) {
            $enabled = ! empty($_POST['ariasesu_2fa_enabled']);
            if ($enabled) {
                update_user_meta($userId, 'ariasesu_2fa_enabled', '1');
                update_option('ariasesu_2fa_enabled', true, false);
            } else {
                delete_user_meta($userId, 'ariasesu_2fa_enabled');
                delete_user_meta($userId, 'ariasesu_2fa_challenge');
            }
        }
    }
}

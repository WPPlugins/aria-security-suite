<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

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
        if (! current_user_can('manage_options') && get_current_user_id() !== (int) $user->ID) {
            return;
        }
        if (! user_can($user, 'manage_options')) {
            return;
        }
        $on = (bool) get_user_meta($user->ID, 'ariasesu_2fa_enabled', true);
        wp_nonce_field('ariasesu_2fa_profile', 'ariasesu_2fa_nonce');
        echo '<h2>' . esc_html__('Aria 2FA', 'aria-security-suite') . '</h2>';
        echo '<table class="form-table" role="presentation"><tr>';
        echo '<th scope="row">' . esc_html__('Enable API 2FA', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_2fa_enabled" value="1" ' . checked($on, true, false) . ' /> ';
        echo esc_html__('Require a second factor via the central API after password.', 'aria-security-suite') . '</label>';
        echo '</td></tr></table>';
    }

    public static function save(int $userId): void
    {
        if (! isset($_POST['ariasesu_2fa_nonce']) || ! wp_verify_nonce(sanitize_text_field((string) wp_unslash($_POST['ariasesu_2fa_nonce'])), 'ariasesu_2fa_profile')) {
            return;
        }
        if (! current_user_can('edit_user', $userId)) {
            return;
        }
        $enabled = ! empty($_POST['ariasesu_2fa_enabled']);
        if ($enabled) {
            update_user_meta($userId, 'ariasesu_2fa_enabled', '1');
        } else {
            delete_user_meta($userId, 'ariasesu_2fa_enabled');
            delete_user_meta($userId, 'ariasesu_2fa_challenge');
        }
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Auth\QrCodeSvg;
use AriaSecuritySuite\Auth\Totp;
use AriaSecuritySuite\Auth\TwoFactor;
use AriaSecuritySuite\Auth\WebAuthn;
use AriaSecuritySuite\Crypto\Vault;
use AriaSecuritySuite\Settings\Options;

final class ProfileFields
{
    public static function register(): void
    {
        add_action('show_user_profile', [self::class, 'render']);
        add_action('edit_user_profile', [self::class, 'render']);
        add_action('personal_options_update', [self::class, 'save']);
        add_action('edit_user_profile_update', [self::class, 'save']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueueProfileAssets']);
    }

    public static function enqueueProfileAssets(string $hook): void
    {
        if (! Options::passkeysEnabled()) {
            return;
        }
        if ($hook !== 'profile.php' && $hook !== 'user-edit.php') {
            return;
        }
        wp_enqueue_script(
            'aria-security-suite-webauthn',
            plugins_url('assets/webauthn.js', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION,
            ['in_footer' => true]
        );
        wp_localize_script('aria-security-suite-webauthn', 'ariasesuWebAuthn', [
            'root' => esc_url_raw(rest_url('aria-security-suite/v1/webauthn/')),
            'nonce' => wp_create_nonce('wp_rest'),
        ]);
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
                $qrSvg = QrCodeSvg::render($uri, 180);
                if ($qrSvg !== '') {
                    // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
                    echo '<p>' . $qrSvg . '</p>';
                }
                echo '<p><code>' . esc_html($pending) . '</code></p>';
                echo '<p class="description">' . esc_html__('Scan the QR code (generated locally) or add this secret to your authenticator app, then enter a 6-digit code to confirm.', 'aria-security-suite') . '</p>';
                echo '<p><input type="text" name="ariasesu_totp_confirm" class="regular-text" autocomplete="one-time-code" placeholder="123456" /></p>';
                echo '<p><label><input type="checkbox" name="ariasesu_totp_cancel" value="1" /> ' . esc_html__('Cancel pending setup', 'aria-security-suite') . '</label></p>';
                echo '<p><a href="' . esc_url($uri, ['otpauth']) . '">' . esc_html__('Open otpauth URI', 'aria-security-suite') . '</a></p>';
                $errMsg = get_transient('ariasesu_totp_err_' . $user->ID);
                if (is_string($errMsg) && $errMsg !== '') {
                    delete_transient('ariasesu_totp_err_' . $user->ID);
                    echo '<div class="notice notice-error inline"><p>' . esc_html($errMsg) . '</p></div>';
                }
            }
        }
        echo '</td></tr>';

        if (Options::passkeysEnabled() && $user->ID === get_current_user_id()) {
            $creds = WebAuthn::getUserCredentials($user->ID);
            echo '<tr><th scope="row">' . esc_html__('Passkeys (WebAuthn)', 'aria-security-suite') . '</th><td>';
            if ($creds !== []) {
                echo '<ul style="margin-top:0;">';
                foreach ($creds as $cred) {
                    $label = (string) ($cred['label'] ?? 'Passkey');
                    $created = (int) ($cred['created_at'] ?? 0);
                    $cid = (string) ($cred['id'] ?? '');
                    echo '<li><strong>' . esc_html($label) . '</strong>';
                    if ($created > 0) {
                        echo ' <span class="description">(' . esc_html(wp_date('Y-m-d', $created)) . ')</span>';
                    }
                    echo ' <button type="button" class="button-link ariasesu-passkey-delete" data-id="' . esc_attr($cid) . '">' . esc_html__('Remove', 'aria-security-suite') . '</button></li>';
                }
                echo '</ul>';
            }
            echo '<p><input type="text" id="ariasesu-passkey-label" class="regular-text" placeholder="' . esc_attr__('Device label (e.g. MacBook Touch ID)', 'aria-security-suite') . '" /> ';
            echo '<button type="button" id="ariasesu-passkey-register" class="button">' . esc_html__('Register new passkey', 'aria-security-suite') . '</button></p>';
            echo '<p id="ariasesu-passkey-reg-status" class="description"></p>';
            echo '</td></tr>';
        }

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

        if (! empty($_POST['ariasesu_totp_cancel'])) {
            delete_user_meta($userId, 'ariasesu_totp_pending');
        }

        if (! empty($_POST['ariasesu_totp_disable'])) {
            delete_user_meta($userId, 'ariasesu_totp_secret');
            delete_user_meta($userId, 'ariasesu_totp_enabled');
            delete_user_meta($userId, 'ariasesu_totp_pending');
            delete_user_meta($userId, 'ariasesu_totp_backups');
            delete_user_meta($userId, 'ariasesu_totp_last_step');
            delete_transient('ariasesu_score_cache');
        }

        $confirm = isset($_POST['ariasesu_totp_confirm']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_totp_confirm'])) : '';
        $pending = (string) get_user_meta($userId, 'ariasesu_totp_pending', true);
        if ($confirm !== '' && $pending !== '') {
            $step = Totp::verifyWithStep($pending, $confirm);
            if ($step !== null) {
                try {
                    $stored = Vault::encrypt($pending);
                } catch (\Throwable $e) {
                    $stored = $pending;
                }
                update_user_meta($userId, 'ariasesu_totp_secret', $stored);
                update_user_meta($userId, 'ariasesu_totp_enabled', '1');
                update_user_meta($userId, 'ariasesu_totp_last_step', $step);
                delete_user_meta($userId, 'ariasesu_totp_pending');
                delete_transient('ariasesu_score_cache');
                $codes = Totp::generateBackupCodes();
                $hashes = [];
                foreach ($codes as $code) {
                    $hashes[] = wp_hash_password($code);
                }
                update_user_meta($userId, 'ariasesu_totp_backups', $hashes);
                update_user_meta($userId, 'ariasesu_totp_backup_once', $codes);
            } else {
                set_transient('ariasesu_totp_err_' . $userId, __('Invalid or expired authenticator code. TOTP was not enabled.', 'aria-security-suite'), 120);
            }
        }

        if (user_can($userId, 'manage_options')) {
            $enabled = ! empty($_POST['ariasesu_2fa_enabled']);
            if ($enabled) {
                update_user_meta($userId, 'ariasesu_2fa_enabled', '1');
                update_option('ariasesu_2fa_enabled', true, false);
            } else {
                delete_user_meta($userId, 'ariasesu_2fa_enabled');
                delete_user_meta($userId, 'ariasesu_2fa_challenge');
                $remaining = get_users([
                    'role' => 'administrator',
                    'number' => 1,
                    'fields' => 'ID',
                    'meta_key' => 'ariasesu_2fa_enabled',
                    'meta_value' => '1',
                ]);
                if ($remaining === []) {
                    update_option('ariasesu_2fa_enabled', false, false);
                }
            }
            delete_transient('ariasesu_score_cache');
        }
    }
}

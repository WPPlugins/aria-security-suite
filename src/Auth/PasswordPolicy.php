<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

/**
 * Local password rules and optional Have I Been Pwned k-anonymity check.
 */
final class PasswordPolicy
{
    public static function register(): void
    {
        add_action('user_profile_update_errors', [self::class, 'onProfileErrors'], 10, 3);
        add_filter('registration_errors', [self::class, 'onRegistration'], 10, 3);
        add_action('validate_password_reset', [self::class, 'onReset'], 10, 2);
        add_filter('woocommerce_process_registration_errors', [self::class, 'onWooRegistration'], 10, 4);
    }

    /**
     * @param \WP_Error $errors
     * @param bool      $update
     * @param \stdClass $user
     */
    public static function onProfileErrors($errors, $update, $user): void
    {
        unset($update);
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $pass = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
        if ($pass === '') {
            return;
        }
        self::addErrors($errors, $pass, isset($user->user_login) ? (string) $user->user_login : '');
    }

    /**
     * @param \WP_Error $errors
     */
    public static function onRegistration($errors, string $sanitizedUserLogin, string $userEmail)
    {
        unset($userEmail);
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $pass = isset($_POST['user_pass']) ? (string) wp_unslash($_POST['user_pass']) : '';
        if ($pass === '' && isset($_POST['pass1'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $pass = (string) wp_unslash($_POST['pass1']);
        }
        if ($pass !== '') {
            self::addErrors($errors, $pass, $sanitizedUserLogin);
        }

        return $errors;
    }

    /**
     * @param \WP_Error $errors
     */
    public static function onReset($errors, $user): void
    {
        unset($user);
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $pass = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
        if ($pass !== '') {
            self::addErrors($errors, $pass, '');
        }
    }

    /**
     * WooCommerce passes the raw registration fields. They are not guaranteed to be strings.
     *
     * @param mixed $errors
     * @param mixed $username
     * @param mixed $password
     * @param mixed $email
     * @return mixed
     */
    public static function onWooRegistration($errors, $username, $password, $email)
    {
        unset($email);
        if (! is_string($password) || $password === '') {
            return $errors;
        }

        self::addErrors($errors, $password, is_string($username) ? $username : '');

        return $errors;
    }

    /**
     * @param mixed $errors
     */
    private static function addErrors($errors, string $password, string $login): void
    {
        if (! $errors instanceof \WP_Error || ! Options::passwordPolicyEnabled()) {
            return;
        }
        $min = Options::getPasswordMinLength();
        if (strlen($password) < $min) {
            $errors->add(
                'ariasesu_pass_len',
                sprintf(
                    /* translators: %d: minimum length */
                    __('Password must be at least %d characters.', 'aria-security-suite'),
                    $min
                )
            );
        }
        if (! preg_match('/[A-Za-z]/', $password) || ! preg_match('/\d/', $password)) {
            $errors->add('ariasesu_pass_mix', __('Password must include letters and numbers.', 'aria-security-suite'));
        }
        if ($login !== '' && strtolower($password) === strtolower($login)) {
            $errors->add('ariasesu_pass_login', __('Password cannot match the username.', 'aria-security-suite'));
        }
        if (Options::hibpEnabled() && self::isPwned($password)) {
            $errors->add('ariasesu_pass_pwned', __('This password appears in a public breach list. Choose another.', 'aria-security-suite'));
        }
    }

    private static function isPwned(string $password): bool
    {
        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);
        $response = wp_remote_get('https://api.pwnedpasswords.com/range/' . $prefix, [
            'timeout' => 2,
            'headers' => [
                'Add-Padding' => 'true',
                'User-Agent' => 'Aria-Security-Suite',
            ],
        ]);
        if (is_wp_error($response)) {
            return false;
        }
        $body = strtoupper((string) wp_remote_retrieve_body($response));
        foreach (preg_split('/\r\n|\r|\n/', $body) ?: [] as $line) {
            $parts = explode(':', $line, 2);
            if (isset($parts[0]) && hash_equals($parts[0], $suffix)) {
                return ((int) ($parts[1] ?? 0)) > 0;
            }
        }

        return false;
    }
}

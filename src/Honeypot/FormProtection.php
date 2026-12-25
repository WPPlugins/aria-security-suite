<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Honeypot;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Ip\ClientIp;

final class FormProtection
{
    public static function register(): void
    {
        if (! Options::formHoneypotEnabled()) {
            return;
        }

        // Hook into WP forms (Comments, Registration)
        add_action('comment_form_after_fields', [self::class, 'renderHoneypotField']);
        add_action('comment_form_logged_in_after', [self::class, 'renderHoneypotField']);
        add_action('register_form', [self::class, 'renderHoneypotField']);
        add_action('wp_enqueue_scripts', [self::class, 'enqueueStyles']);

        // Check submission
        add_filter('preprocess_comment', [self::class, 'checkHoneypot']);
        add_filter('registration_errors', [self::class, 'checkRegistrationHoneypot'], 10, 3);

        // Contact Form 7 Support
        add_filter('wpcf7_form_elements', [self::class, 'appendCf7Honeypot']);
        add_action('wpcf7_before_send_mail', [self::class, 'checkCf7Honeypot'], 10, 3);
    }

    public static function enqueueStyles(): void
    {
        wp_enqueue_style(
            'aria-security-suite-frontend',
            plugins_url('assets/frontend.css', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION
        );
    }

    public static function renderHoneypotField(): void
    {
        $name = self::getFieldName();
        echo '<p class="ariasesu-hp-form"><label>' . esc_html__('Leave this field empty:', 'aria-security-suite') . ' <input type="text" name="' . esc_attr($name) . '" value="" tabindex="-1" autocomplete="off" /></label></p>';
    }

    private static function getFieldName(): string
    {
        return 'ariasesu_hp_' . substr(md5(gmdate('Y-m-d') . NONCE_SALT), 0, 8);
    }

    public static function checkHoneypot(array $commentdata): array
    {
        $name = self::getFieldName();
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (isset($_POST[$name]) && $_POST[$name] !== '') {
            self::logSpamAttempt();
            wp_die(esc_html__('Spam detected.', 'aria-security-suite'), esc_html__('Error', 'aria-security-suite'), ['response' => 403]);
        }
        return $commentdata;
    }

    /**
     * @param \WP_Error $errors
     * @param string $sanitized_user_login
     * @param string $user_email
     * @return \WP_Error
     */
    public static function checkRegistrationHoneypot(\WP_Error $errors, string $sanitized_user_login, string $user_email): \WP_Error
    {
        $name = self::getFieldName();
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (isset($_POST[$name]) && $_POST[$name] !== '') {
            self::logSpamAttempt();
            $errors->add('spam_detected', esc_html__('Registration blocked for security reasons.', 'aria-security-suite'));
        }
        return $errors;
    }

    public static function appendCf7Honeypot(string $html): string
    {
        $name = self::getFieldName();
        $field = '<p class="ariasesu-hp-form"><label>'
            . esc_html__('Leave this field empty:', 'aria-security-suite')
            . ' <input type="text" name="' . esc_attr($name) . '" value="" tabindex="-1" autocomplete="off" /></label></p>';

        return $html . $field;
    }

    /**
     * @param mixed $contact_form
     * @param bool  $abort
     * @param mixed $submission
     */
    public static function checkCf7Honeypot($contact_form, &$abort = false, $submission = null): void
    {
        unset($contact_form, $submission);
        $name = self::getFieldName();
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (isset($_POST[$name]) && (string) wp_unslash($_POST[$name]) !== '') {
            self::logSpamAttempt();
            $abort = true;
        }
    }

    private static function logSpamAttempt(): void
    {
        \AriaSecuritySuite\Logging\RemoteLogger::log('honeypot', 'notice', 'Form honeypot triggered', [
            'source' => 'core',
            'ip' => ClientIp::get(),
        ]);
    }
}

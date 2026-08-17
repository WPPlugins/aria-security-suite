<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Honeypot;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Invisible honeypot for popular form plugins and WooCommerce.
 */
final class ThirdPartyForms
{
    public static function register(): void
    {
        if (! Options::formHoneypotEnabled()) {
            return;
        }
        add_action('gform_pre_render', [self::class, 'gravityAddField']);
        add_filter('gform_validation', [self::class, 'gravityValidate']);
        add_action('wpforms_frontend_output', [self::class, 'printField'], 10, 0);
        add_action('wpforms_process', [self::class, 'wpformsValidate'], 5, 3);
        add_action('elementor_pro/forms/validation', [self::class, 'elementorValidate'], 10, 2);
        add_action('woocommerce_register_form', [self::class, 'printField']);
        add_filter('woocommerce_registration_errors', [self::class, 'wooRegisterValidate'], 10, 3);
        add_action('woocommerce_after_order_notes', [self::class, 'printField']);
        add_action('woocommerce_checkout_process', [self::class, 'wooCheckoutValidate']);
        add_action('fluentform/render_item_submit_button', [self::class, 'printField'], 5);
        add_filter('fluentform/validation_errors', [self::class, 'fluentValidate'], 10, 1);
    }

    public static function fieldName(): string
    {
        return 'ariasesu_hp_' . substr(md5(gmdate('Y-m-d') . NONCE_SALT), 0, 8);
    }

    public static function printField(): void
    {
        $name = self::fieldName();
        echo '<p class="ariasesu-hp-form"><label>' . esc_html__('Leave this field empty:', 'aria-security-suite');
        echo ' <input type="text" name="' . esc_attr($name) . '" value="" tabindex="-1" autocomplete="off" /></label></p>';
    }

    public static function isTripped(): bool
    {
        $name = self::fieldName();
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        return isset($_POST[$name]) && (string) wp_unslash($_POST[$name]) !== '';
    }

    /**
     * @param array<string, mixed> $form
     * @return array<string, mixed>
     */
    public static function gravityAddField($form)
    {
        if (! is_array($form)) {
            return $form;
        }
        echo '<div class="ariasesu-hp-form">';
        self::printField();
        echo '</div>';

        return $form;
    }

    /**
     * @param array<string, mixed> $validation
     * @return array<string, mixed>
     */
    public static function gravityValidate($validation)
    {
        if (self::isTripped()) {
            self::log('gravity');
            if (is_array($validation)) {
                $validation['is_valid'] = false;
            }
        }

        return $validation;
    }

    /**
     * @param array<string, mixed> $fields
     * @param array<string, mixed> $entry
     * @param array<string, mixed> $form
     */
    public static function wpformsValidate($fields, $entry, $form): void
    {
        unset($fields, $entry, $form);
        if (self::isTripped() && function_exists('wpforms') && isset(wpforms()->process)) {
            self::log('wpforms');
            wpforms()->process->errors['header'] = __('Spam detected.', 'aria-security-suite');
        }
    }

    /**
     * @param mixed $record
     * @param mixed $ajax
     */
    public static function elementorValidate($record, $ajax): void
    {
        unset($record);
        if (self::isTripped() && is_object($ajax) && method_exists($ajax, 'add_error')) {
            self::log('elementor');
            $ajax->add_error('honeypot', __('Spam detected.', 'aria-security-suite'));
        }
    }

    /**
     * @param \WP_Error $errors
     */
    public static function wooRegisterValidate($errors, string $username, string $email)
    {
        unset($username, $email);
        if (self::isTripped()) {
            self::log('woo_register');
            $errors->add('ariasesu_hp', __('Registration blocked for security reasons.', 'aria-security-suite'));
        }

        return $errors;
    }

    public static function wooCheckoutValidate(): void
    {
        if (self::isTripped()) {
            self::log('woo_checkout');
            wc_add_notice(__('Checkout blocked for security reasons.', 'aria-security-suite'), 'error');
        }
    }

    /**
     * @param array<string, mixed> $errors
     * @return array<string, mixed>
     */
    public static function fluentValidate($errors)
    {
        if (self::isTripped()) {
            self::log('fluentform');
            if (! is_array($errors)) {
                $errors = [];
            }
            $errors['ariasesu'] = [__('Spam detected.', 'aria-security-suite')];
        }

        return $errors;
    }

    private static function log(string $source): void
    {
        RemoteLogger::log('honeypot', 'notice', 'Form honeypot triggered', [
            'source' => $source,
            'ip' => ClientIp::get(),
        ]);
    }
}

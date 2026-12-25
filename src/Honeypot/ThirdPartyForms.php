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
        add_filter('gform_submit_button', [self::class, 'gravityAddField'], 10, 2);
        add_filter('gform_validation', [self::class, 'gravityValidate']);
        add_action('wpforms_frontend_output', [self::class, 'printField'], 10, 0);
        add_action('wpforms_process', [self::class, 'wpformsValidate'], 5, 3);
        add_action('elementor_pro/forms/render/item', [self::class, 'elementorPrintFieldOnce'], 10, 3);
        add_action('elementor_pro/forms/validation', [self::class, 'elementorValidate'], 10, 2);
        add_action('woocommerce_register_form', [self::class, 'printField']);
        add_filter('woocommerce_registration_errors', [self::class, 'wooRegisterValidate'], 10, 3);
        add_action('woocommerce_after_order_notes', [self::class, 'printField']);
        add_action('woocommerce_checkout_process', [self::class, 'wooCheckoutValidate']);
        add_action('fluentform/render_item_submit_button', [self::class, 'printField'], 5);
        add_filter('fluentform/validation_errors', [self::class, 'fluentValidate'], 10, 2);
    }

    public static function fieldName(?string $day = null): string
    {
        $date = $day ?? gmdate('Y-m-d');

        return 'ariasesu_hp_' . substr(md5($date . NONCE_SALT), 0, 8);
    }

    /**
     * @return list<string>
     */
    public static function acceptedFieldNames(): array
    {
        return [
            self::fieldName(gmdate('Y-m-d')),
            self::fieldName(gmdate('Y-m-d', time() - DAY_IN_SECONDS)),
        ];
    }

    private static array $elementorRenderedForms = [];

    public static function fieldHtml(): string
    {
        $name = self::fieldName();

        return '<p class="ariasesu-hp-form"><label>' . esc_html__('Leave this field empty:', 'aria-security-suite')
            . ' <input type="text" name="' . esc_attr($name) . '" value="" tabindex="-1" autocomplete="off" /></label></p>';
    }

    public static function printField(): void
    {
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        echo self::fieldHtml();
    }

    /**
     * @param array<string, mixed>|null $source
     */
    public static function isTripped(?array $source = null): bool
    {
        $data = $source ?? $_POST;
        foreach (self::acceptedFieldNames() as $name) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            if (isset($data[$name]) && is_scalar($data[$name]) && (string) wp_unslash((string) $data[$name]) !== '') {
                return true;
            }
        }

        return false;
    }

    /**
     * Inject the honeypot field inside the Gravity Forms <form> element right before the submit button.
     *
     * @param string               $button
     * @param array<string, mixed> $form
     */
    public static function gravityAddField($button, $form = []): string
    {
        unset($form);

        return '<div class="ariasesu-hp-form">' . self::fieldHtml() . '</div>' . (string) $button;
    }

    /**
     * Print the honeypot field once per Elementor Pro form inside the <form> markup.
     *
     * @param mixed $item
     * @param int   $itemIndex
     * @param mixed $widget
     * @return mixed
     */
    public static function elementorPrintFieldOnce($item, $itemIndex = 0, $widget = null)
    {
        $formId = (is_object($widget) && method_exists($widget, 'get_id')) ? (string) $widget->get_id() : 'default';
        if ((int) $itemIndex === 0 && ! isset(self::$elementorRenderedForms[$formId])) {
            self::$elementorRenderedForms[$formId] = true;
            self::printField();
        }

        return $item;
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
        unset($fields, $entry);
        if (self::isTripped() && function_exists('wpforms') && isset(wpforms()->process)) {
            self::log('wpforms');
            $formId = is_array($form) && isset($form['id']) ? $form['id'] : 0;
            wpforms()->process->errors[$formId]['header'] = __('Spam detected.', 'aria-security-suite');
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
     * @param mixed $errors
     * @param mixed $username
     * @param mixed $email
     * @return mixed
     */
    public static function wooRegisterValidate($errors, $username = '', $email = '')
    {
        unset($username, $email);
        if (self::isTripped() && $errors instanceof \WP_Error) {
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
     * @param mixed $errors
     * @param mixed $data
     * @return array<string, mixed>
     */
    public static function fluentValidate($errors, $data = [])
    {
        $tripped = is_array($data) && self::isTripped($data);
        if (! $tripped && isset($_POST['data']) && is_string($_POST['data'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            parse_str((string) wp_unslash($_POST['data']), $parsed);
            if (is_array($parsed) && self::isTripped($parsed)) {
                $tripped = true;
            }
        }
        if (! $tripped) {
            $tripped = self::isTripped();
        }
        if ($tripped) {
            self::log('fluentform');
            if (! is_array($errors)) {
                $errors = [];
            }
            $errors['ariasesu'] = [__('Spam detected.', 'aria-security-suite')];
        }

        return is_array($errors) ? $errors : [];
    }

    private static function log(string $source): void
    {
        RemoteLogger::log('honeypot', 'notice', 'Form honeypot triggered', [
            'source' => $source,
            'ip' => ClientIp::get(),
        ]);
    }
}

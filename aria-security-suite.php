<?php

/**
 * Plugin Name:       Aria Security Suite
 * Plugin URI:        https://ariacoder.ir/aria-security-suite-wordpress/
 * Description:       Standalone WordPress security: local WAF, TOTP 2FA, malware scanner, hardening, and optional Enterprise API.
 * Version:           1.4.0
 * Requires at least: 6.8
 * Requires PHP:      8.2
 * Tested up to:      7.1
 * Author:            Alireza Aminzadeh
 * Author URI:        https://github.com/alireza-aminzadeh
 * License:           GPL-2.0-or-later
 * Text Domain:       aria-security-suite
 */

declare(strict_types=1);

if (! defined('ABSPATH')) {
    exit;
}

define('ARIASECU_VERSION', '1.4.0');
define('ARIASECU_MIN_WP', '6.8');
define('ARIASECU_MIN_PHP', '8.2');
define('ARIASECU_PLUGIN_FILE', __FILE__);
define('ARIASECU_PLUGIN_DIR', plugin_dir_path(__FILE__));

$ariasesu_wp_version = isset($GLOBALS['wp_version']) ? (string) $GLOBALS['wp_version'] : '0';
if (version_compare(PHP_VERSION, ARIASECU_MIN_PHP, '<') || version_compare($ariasesu_wp_version, ARIASECU_MIN_WP, '<')) {
    add_action('admin_notices', static function (): void {
        if (! current_user_can('activate_plugins') && ! current_user_can('manage_network_plugins')) {
            return;
        }
        $running_wp = isset($GLOBALS['wp_version']) ? (string) $GLOBALS['wp_version'] : '?';
        echo '<div class="notice notice-error"><p>';
        echo esc_html(
            sprintf(
                /* translators: 1: required WordPress version, 2: required PHP version, 3: current WordPress version, 4: current PHP version */
                __('Aria Security Suite needs WordPress %1$s or newer and PHP %2$s or newer. This site is running WordPress %3$s and PHP %4$s, so protection is paused.', 'aria-security-suite'),
                ARIASECU_MIN_WP,
                ARIASECU_MIN_PHP,
                $running_wp,
                PHP_VERSION
            )
        );
        echo '</p></div>';
    });

    return;
}

if (file_exists(ARIASECU_PLUGIN_DIR . 'vendor/autoload.php')) {
    require_once ARIASECU_PLUGIN_DIR . 'vendor/autoload.php';
} else {
    spl_autoload_register(
        static function (string $class): void {
            $prefix = 'AriaSecuritySuite\\';
            if (strncmp($prefix, $class, strlen($prefix)) !== 0) {
                return;
            }
            $relative = substr($class, strlen($prefix));
            $path = ARIASECU_PLUGIN_DIR . 'src/' . str_replace('\\', '/', $relative) . '.php';
            if (is_readable($path)) {
                require $path;
            }
        }
    );
}

register_activation_hook(__FILE__, static function (): void {
    \AriaSecuritySuite\Plugin::activate();
});

register_deactivation_hook(__FILE__, static function (): void {
    \AriaSecuritySuite\Plugin::deactivate();
});

add_filter('cron_schedules', static function (array $schedules): array {
    if (! isset($schedules['ariasesu_15min'])) {
        $schedules['ariasesu_15min'] = [
            'interval' => 15 * MINUTE_IN_SECONDS,
            'display' => did_action('after_setup_theme')
                ? __('Every 15 minutes (Aria Security Suite)', 'aria-security-suite')
                : 'Every 15 minutes (Aria Security Suite)',
        ];
    }
    if (! isset($schedules['weekly'])) {
        $schedules['weekly'] = [
            'interval' => WEEK_IN_SECONDS,
            'display' => did_action('after_setup_theme')
                ? __('Once Weekly', 'aria-security-suite')
                : 'Once Weekly',
        ];
    }

    return $schedules;
});

add_action('plugins_loaded', static function (): void {
    \AriaSecuritySuite\Plugin::instance()->boot();
}, 1);

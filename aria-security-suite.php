<?php

/**
 * Plugin Name:       Aria Security Suite
 * Plugin URI:        https://ariacoder.ir/aria-security-suite-wordpress/
 * Description:       Standalone WordPress security: local WAF, TOTP 2FA, malware scanner, hardening, and optional Enterprise API.
 * Version: 1.3.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Alireza Aminzadeh
 * Author URI:        https://github.com/alireza-aminzadeh
 * License:           GPL-2.0-or-later
 * Text Domain:       aria-security-suite
 */

declare(strict_types=1);

if (! defined('ABSPATH')) {
    exit;
}

define('ARIASECU_VERSION', '1.3.0');
define('ARIASECU_PLUGIN_FILE', __FILE__);
define('ARIASECU_PLUGIN_DIR', plugin_dir_path(__FILE__));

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
            'display' => __('Every 15 minutes (Aria Security Suite)', 'aria-security-suite'),
        ];
    }
    if (! isset($schedules['weekly'])) {
        $schedules['weekly'] = [
            'interval' => WEEK_IN_SECONDS,
            'display' => __('Once Weekly', 'aria-security-suite'),
        ];
    }

    return $schedules;
});

add_action('plugins_loaded', static function (): void {
    \AriaSecuritySuite\Plugin::instance()->boot();
}, 1);

<?php
/**
 * Plugin Name: Aria — MU early loader (optional)
 * Description: Loads Aria Security Suite before normal plugins. Copy this file to wp-content/mu-plugins/ (do not activate the same plugin twice from Plugins menu if you load it only here).
 * Version: 1.5.0
 *
 * @package AriaSecuritySuite
 */

declare(strict_types=1);

if (! defined('ABSPATH')) {
    exit;
}

$ariasesu_main = WP_PLUGIN_DIR . '/aria-security-suite/aria-security-suite.php';
if (is_readable($ariasesu_main)) {
    require_once $ariasesu_main;
    add_action('admin_init', static function (): void {
        if (! get_transient('ariasesu_mu_crons_checked')) {
            \AriaSecuritySuite\Plugin::ensureCrons();
            set_transient('ariasesu_mu_crons_checked', '1', HOUR_IN_SECONDS);
        }
    }, 50);
}

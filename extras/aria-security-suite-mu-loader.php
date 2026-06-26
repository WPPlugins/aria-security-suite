<?php
/**
 * Plugin Name: Aria — MU early loader (optional)
 * Description: Loads Aria Security Suite before normal plugins. Copy this file to wp-content/mu-plugins/ (do not activate the same plugin twice from Plugins menu if you load it only here).
 * Version: 1.0.0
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
}

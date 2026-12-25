<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Database;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Warns when the default wp_ prefix is used (blind SQL / automated tooling).
 */
final class TablePrefixAdvisor
{
    public static function register(): void
    {
        add_action('admin_notices', [self::class, 'maybeNotice']);
    }

    public static function maybeNotice(): void
    {
        if (! is_admin() || ! current_user_can('manage_options')) {
            return;
        }
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        if ($screen === null || strpos((string) $screen->id, 'aria-security-suite') === false) {
            return;
        }
        global $wpdb;
        $prefix = isset($wpdb->prefix) ? (string) $wpdb->prefix : '';
        if ($prefix !== '' && $prefix !== 'wp_') {
            return;
        }
        echo '<div class="notice notice-warning"><p>';
        echo esc_html__(
            'WP Security: Your database table prefix is the default (wp_). Plan a controlled migration to a unique prefix to reduce automated table-targeted attacks.',
            'aria-security-suite'
        );
        echo ' ';
        echo '<a href="' . esc_url(admin_url('admin.php?page=aria-security-suite-hardening')) . '">' . esc_html__('Open Aria Security settings', 'aria-security-suite') . '</a>';
        echo '</p></div>';
    }
}

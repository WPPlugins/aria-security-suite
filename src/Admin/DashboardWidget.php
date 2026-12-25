<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

final class DashboardWidget
{
    public static function register(): void
    {
        add_action('wp_dashboard_setup', [self::class, 'addDashboardWidget']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueueStyles']);
    }

    public static function enqueueStyles(string $hook): void
    {
        if ($hook !== 'index.php') {
            return;
        }
        wp_enqueue_style(
            'aria-security-suite-admin',
            plugins_url('assets/admin.css', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION
        );
    }

    public static function addDashboardWidget(): void
    {
        if (! current_user_can('manage_options')) {
            return;
        }

        wp_add_dashboard_widget(
            'ariasesu_dashboard_widget',
            __('Aria Status', 'aria-security-suite'),
            [self::class, 'renderWidget']
        );
    }

    public static function renderWidget(): void
    {
        $scoreData = SecurityScore::calculate();
        $configured = Options::isConfigured();
        $gradeClass = 'ariasesu-dw-score--' . strtolower($scoreData['grade']);

        echo '<div class="ariasesu-dw-header">';
        echo '<div>';
        echo '<strong>' . esc_html__('Security Score:', 'aria-security-suite') . '</strong>';
        echo '<div class="ariasesu-dw-score ' . esc_attr($gradeClass) . '">' . esc_html((string) $scoreData['score']) . '/100 (' . esc_html($scoreData['grade']) . ')</div>';
        echo '</div>';

        echo '<div class="ariasesu-dw-status-col">';
        if ($configured) {
            echo '<span class="ariasesu-badge ariasesu-badge--ok">' . esc_html__('API Connected', 'aria-security-suite') . '</span>';
        } else {
            echo '<span class="ariasesu-badge ariasesu-badge--warn">' . esc_html__('API Disconnected', 'aria-security-suite') . '</span>';
        }
        echo '</div>';
        echo '</div>';

        echo '<ul class="ariasesu-dw-list">';

        if (! Options::localWafEnabled() && ! Options::isConfigured()) {
            $wafStatus = __('Disabled', 'aria-security-suite');
        } elseif (Options::getWafMode() === 'monitor') {
            $wafStatus = __('Monitor-Only', 'aria-security-suite');
        } elseif (Options::isConfigured() && Options::getFailMode() === 'closed') {
            $wafStatus = __('Strict', 'aria-security-suite');
        } else {
            $wafStatus = __('Active', 'aria-security-suite');
        }
        echo '<li><span class="dashicons dashicons-shield"></span> <strong>' . esc_html__('Firewall (WAF):', 'aria-security-suite') . '</strong> ' . esc_html($wafStatus) . '</li>';

        $loginHidden = Options::hideLoginEnabled() ? __('Yes', 'aria-security-suite') : __('No', 'aria-security-suite');
        echo '<li><span class="dashicons dashicons-hidden"></span> <strong>' . esc_html__('Hide Login:', 'aria-security-suite') . '</strong> ' . esc_html($loginHidden) . '</li>';

        $scannerStatus = Options::scannerEnabled() ? __('Enabled', 'aria-security-suite') : __('Disabled', 'aria-security-suite');
        echo '<li><span class="dashicons dashicons-search"></span> <strong>' . esc_html__('Malware Scanner:', 'aria-security-suite') . '</strong> ' . esc_html($scannerStatus) . '</li>';

        echo '</ul>';

        if (! empty($scoreData['recommendations'])) {
            echo '<div class="ariasesu-dw-rec">';
            echo '<strong>' . esc_html__('Recommendation:', 'aria-security-suite') . '</strong>';
            echo esc_html($scoreData['recommendations'][0]);
            echo '</div>';
        }

        echo '<div class="ariasesu-dw-footer">';
        echo '<a href="' . esc_url(admin_url('admin.php?page=aria-security-suite')) . '" class="button button-primary">' . esc_html__('Security Center', 'aria-security-suite') . '</a>';
        echo '</div>';
    }
}

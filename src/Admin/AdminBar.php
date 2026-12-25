<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use WP_Admin_Bar;

final class AdminBar
{
    public static function register(): void
    {
        add_action('admin_bar_menu', [self::class, 'addNodes'], 99);
        add_action('wp_enqueue_scripts', [self::class, 'enqueueStyles']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueueStyles']);
    }

    public static function enqueueStyles(): void
    {
        if (is_admin_bar_showing() && current_user_can('manage_options')) {
            $css = '
                #wpadminbar .ariasesu-grade-a .ab-icon:before { color: #46b450; content: "\f332"; }
                #wpadminbar .ariasesu-grade-b .ab-icon:before { color: #ffba00; content: "\f332"; }
                #wpadminbar .ariasesu-grade-c .ab-icon:before { color: #f56e28; content: "\f332"; }
                #wpadminbar .ariasesu-grade-d .ab-icon:before,
                #wpadminbar .ariasesu-grade-f .ab-icon:before { color: #d63638; content: "\f332"; }
                #wpadminbar .ariasesu-adminbar-warn { color: #f86368; font-weight: 600; }
            ';
            wp_add_inline_style('admin-bar', $css);
        }
        if (is_admin() && current_user_can('manage_options')) {
            wp_add_inline_style(
                'admin-menu',
                '.ariasesu-submenu-icon{font-size:16px;line-height:1;vertical-align:middle;margin-inline-end:6px;margin-top:-2px;}'
            );
        }
    }

    public static function addNodes(WP_Admin_Bar $wp_admin_bar): void
    {
        if (! current_user_can('manage_options')) {
            return;
        }
        $scoreData = get_transient('ariasesu_score_cache');
        if (! is_array($scoreData) || ! isset($scoreData['score'], $scoreData['grade'])) {
            $scoreData = SecurityScore::calculate();
            set_transient('ariasesu_score_cache', $scoreData, 5 * MINUTE_IN_SECONDS);
        }
        $grade = strtolower($scoreData['grade']);
        $lockdown = \AriaSecuritySuite\Firewall\LockdownMode::isActive();
        $scoreText = $lockdown
            ? esc_html__('LOCKDOWN ACTIVE', 'aria-security-suite')
            : esc_html__('Security', 'aria-security-suite') . ': ' . $scoreData['grade'];

        // Main parent node
        $wp_admin_bar->add_node([
            'id' => 'ariasesu-main',
            'title' => '<span class="ab-icon"></span><span class="ab-label">' . $scoreText . '</span>',
            'href' => admin_url('admin.php?page=aria-security-suite'),
            'meta' => [
                'class' => $lockdown ? 'ariasesu-grade-f' : 'ariasesu-grade-' . $grade,
                'title' => esc_html__('Enterprise Security', 'aria-security-suite')
            ]
        ]);

        // Child node: Settings
        $wp_admin_bar->add_node([
            'parent' => 'ariasesu-main',
            'id' => 'ariasesu-dashboard',
            'title' => esc_html__('Security Dashboard', 'aria-security-suite'),
            'href' => admin_url('admin.php?page=aria-security-suite'),
        ]);

        // Child node: Firewall
        $wp_admin_bar->add_node([
            'parent' => 'ariasesu-main',
            'id' => 'ariasesu-waf',
            'title' => esc_html__('Firewall (WAF) Settings', 'aria-security-suite'),
            'href' => admin_url('admin.php?page=aria-security-suite-waf'),
        ]);

        // Child node: Scanner
        $wp_admin_bar->add_node([
            'parent' => 'ariasesu-main',
            'id' => 'ariasesu-scanner',
            'title' => esc_html__('Malware Scanner', 'aria-security-suite'),
            'href' => admin_url('admin.php?page=aria-security-suite-integrity'),
        ]);
        
        if ($scoreData['score'] < 70) {
            $wp_admin_bar->add_node([
                'parent' => 'ariasesu-main',
                'id' => 'ariasesu-warning',
                'title' => '<span class="ariasesu-adminbar-warn">' . esc_html__('Improve your security score', 'aria-security-suite') . '</span>',
                'href' => admin_url('admin.php?page=aria-security-suite'),
            ]);
        }
    }
}

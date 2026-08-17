<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Multisite;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Admin\AdminUi;
use AriaSecuritySuite\Admin\SecurityScore;
use AriaSecuritySuite\Settings\Options;

/**
 * Network-level overview and default hardening for Multisite.
 */
final class NetworkAdmin
{
    public static function register(): void
    {
        if (! is_multisite()) {
            return;
        }
        add_action('network_admin_menu', [self::class, 'menu']);
        add_action('network_admin_edit_ariasesu_network', [self::class, 'save']);
    }

    public static function menu(): void
    {
        add_menu_page(
            __('Aria Network', 'aria-security-suite'),
            __('Aria Network', 'aria-security-suite'),
            'manage_network_options',
            'aria-security-suite-network',
            [self::class, 'render'],
            'dashicons-shield',
            65
        );
    }

    public static function save(): void
    {
        if (! current_user_can('manage_network_options')) {
            wp_die(esc_html__('Unauthorized.', 'aria-security-suite'));
        }
        check_admin_referer('ariasesu_network_save');
        $on = ! empty($_POST['ariasesu_network_hardening']);
        update_site_option('ariasesu_network_hardening', $on);
        if ($on) {
            foreach (get_sites(['number' => 200]) as $site) {
                switch_to_blog((int) $site->blog_id);
                Options::setHardeningFileEditorEnabled(true);
                Options::setHardeningUserEnumEnabled(true);
                Options::setXmlrpcDisabled(true);
                Options::setLocalWafEnabled(true);
                restore_current_blog();
            }
        }
        wp_safe_redirect(network_admin_url('admin.php?page=aria-security-suite-network&updated=1'));
        exit;
    }

    public static function render(): void
    {
        if (! current_user_can('manage_network_options')) {
            return;
        }
        AdminUi::wrapOpen(__('Aria Network Security', 'aria-security-suite'));
        echo '<form method="post" action="' . esc_url(network_admin_url('edit.php?action=ariasesu_network')) . '">';
        wp_nonce_field('ariasesu_network_save');
        AdminUi::cardOpen(__('Network defaults', 'aria-security-suite'), 'networking');
        echo '<label><input type="checkbox" name="ariasesu_network_hardening" value="1" ' . checked((bool) get_site_option('ariasesu_network_hardening', false), true, false) . ' /> ';
        echo esc_html__('Apply baseline hardening (file editor, user enumeration, XML-RPC, local WAF) to all sites', 'aria-security-suite') . '</label>';
        echo '<p class="submit"><button class="button button-primary" type="submit">' . esc_html__('Save', 'aria-security-suite') . '</button></p>';
        AdminUi::cardClose();
        echo '</form>';

        AdminUi::cardOpen(__('Site scores', 'aria-security-suite'), 'awards');
        echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Site', 'aria-security-suite') . '</th><th>' . esc_html__('Score', 'aria-security-suite') . '</th><th>' . esc_html__('Grade', 'aria-security-suite') . '</th></tr></thead><tbody>';
        foreach (get_sites(['number' => 100]) as $site) {
            switch_to_blog((int) $site->blog_id);
            $score = SecurityScore::calculate();
            $url = get_home_url();
            restore_current_blog();
            echo '<tr><td>' . esc_html($url) . '</td><td>' . esc_html((string) $score['score']) . '</td><td>' . esc_html($score['grade']) . '</td></tr>';
        }
        echo '</tbody></table>';
        AdminUi::cardClose();
        AdminUi::wrapClose();
    }
}

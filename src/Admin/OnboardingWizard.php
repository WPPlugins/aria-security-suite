<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Integrity\MalwareScanner;
use AriaSecuritySuite\Settings\Options;

final class OnboardingWizard
{
    public static function register(): void
    {
        add_action('admin_init', [self::class, 'redirectIfNeeded']);
        add_action('admin_menu', [self::class, 'registerMenu']);
        add_action('wp_ajax_ariasesu_wizard_save', [self::class, 'handleAjaxSave']);
    }

    public static function registerMenu(): void
    {
        add_dashboard_page(
            __('Aria Setup', 'aria-security-suite'),
            __('Aria Setup', 'aria-security-suite'),
            'manage_options',
            'aria-security-suite-wizard',
            [self::class, 'renderWizard']
        );

        // Hide it from menu
        remove_submenu_page('index.php', 'aria-security-suite-wizard');
    }

    public static function redirectIfNeeded(): void
    {
        if (wp_doing_ajax() || is_network_admin() || ! current_user_can('manage_options')) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $page = isset($_GET['page']) ? sanitize_key((string) wp_unslash($_GET['page'])) : '';
        if ($page === 'aria-security-suite-wizard') {
            return;
        }

        $onboardingDone = (bool) get_option('ariasesu_onboarding_done', false);
        if (! $onboardingDone && strpos($page, 'aria-security-suite') === 0) {
            wp_safe_redirect(admin_url('index.php?page=aria-security-suite-wizard'));
            exit;
        }
    }

    public static function handleAjaxSave(): void
    {
        if (! current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }
        check_ajax_referer('wp_rest', 'nonce');

        $level = isset($_POST['level']) ? sanitize_text_field((string) wp_unslash($_POST['level'])) : 'basic';

        // Apply settings based on level (keep Login Honeypot and Hide Login opt-in to prevent accidental lockouts).
        if ($level === 'basic' || $level === 'medium' || $level === 'strict') {
            Options::setFormHoneypotEnabled(true);
            Options::setLocalWafEnabled(true);
            Options::setAuditLogEnabled(true);
            Options::setEndpointRateLimitEnabled(true);
            Options::setLoginAlertsEnabled(true);
        }

        if ($level === 'medium' || $level === 'strict') {
            Options::setXmlrpcMode('disabled');
            Options::setScannerEnabled(true);
            Options::setChecksumEnabled(true);
            Options::setHardeningUserEnumEnabled(true);
            Options::setHardeningFileEditorEnabled(true);
            Options::setNosniffHeaderEnabled(true);
            MalwareScanner::syncSchedule();
        }

        if ($level === 'strict') {
            Options::setLoginIntelFailMode('strict');
            Options::setFailMode('closed');
            Options::setBehavioralAnalysisEnabled(true);
            Options::setHardeningRestLockEnabled(true);
            Options::setPasswordPolicyEnabled(true);
            Options::setEmailDigestEnabled(true);
            \AriaSecuritySuite\Reporting\EmailDigest::syncSchedule();
            if (is_ssl()) {
                Options::setHstsEnabled(true);
                Options::setHardeningSecureCookiesEnabled(true);
            }
        }

        update_option('ariasesu_onboarding_done', true, false);
        delete_transient('ariasesu_score_cache');

        wp_send_json_success(['redirect' => admin_url('admin.php?page=aria-security-suite')]);
    }

    public static function renderWizard(): void
    {
        if (! current_user_can('manage_options')) {
            return;
        }

        // We use a custom layout for wizard without standard WP menu if possible
        echo '<div class="wrap ariasesu-wizard-wrap">';
        echo '<div class="ariasesu-wizard-container">';
        
        echo '<div class="ariasesu-wizard-header">';
        echo '<h1>' . esc_html__('Welcome to Aria Security Suite', 'aria-security-suite') . '</h1>';
        echo '<p>' . esc_html__('Only 3 steps to fully secure your website.', 'aria-security-suite') . '</p>';
        echo '</div>';

        echo '<div class="ariasesu-wizard-steps">';
        
        // Step 1: Welcome
        echo '<div class="ariasesu-wizard-step is-active" id="ariasesu-step-1">';
        echo '<h2>' . esc_html__('Step 1: Required Security Level', 'aria-security-suite') . '</h2>';
        echo '<div class="ariasesu-wizard-levels">';
        
        echo '<label class="ariasesu-level-card">';
        echo '<input type="radio" name="ariasesu_level" value="basic" checked>';
        echo '<strong>' . esc_html__('Basic', 'aria-security-suite') . '</strong>';
        echo '<p>' . esc_html__('Basic security with honeypots and light settings. No significant changes.', 'aria-security-suite') . '</p>';
        echo '</label>';

        echo '<label class="ariasesu-level-card">';
        echo '<input type="radio" name="ariasesu_level" value="medium">';
        echo '<strong>' . esc_html__('Medium - Recommended', 'aria-security-suite') . '</strong>';
        echo '<p>' . esc_html__('Disable XML-RPC, file scanner, official checksums, and hardening. (Hide Login stays opt-in to prevent accidental lockouts.)', 'aria-security-suite') . '</p>';
        echo '</label>';

        echo '<label class="ariasesu-level-card">';
        echo '<input type="radio" name="ariasesu_level" value="strict">';
        echo '<strong>' . esc_html__('Strict', 'aria-security-suite') . '</strong>';
        echo '<p>' . esc_html__('Maximum protection, fast blocking, and deny access on API failure.', 'aria-security-suite') . '</p>';
        echo '</label>';

        echo '</div>';
        echo '<div class="ariasesu-wizard-actions">';
        echo '<button class="button button-primary ariasesu-wizard-next" data-next="2">' . esc_html__('Continue', 'aria-security-suite') . '</button>';
        echo '</div>';
        echo '</div>';

        // Step 2: Saving & Finishing
        echo '<div class="ariasesu-wizard-step" id="ariasesu-step-2">';
        echo '<h2>' . esc_html__('Step 2: Applying Settings', 'aria-security-suite') . '</h2>';
        echo '<p>' . esc_html__('Please wait while the security settings are being applied to your site...', 'aria-security-suite') . '</p>';
        echo '<div class="ariasesu-wizard-loader"></div>';
        echo '</div>';

        echo '</div>'; // steps
        echo '</div>'; // container
        echo '</div>'; // wrap
    }
}

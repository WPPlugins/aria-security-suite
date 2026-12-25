<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Firewall;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

/**
 * Emergency "Under Attack / Lockdown" mode:
 * - Revokes all other user sessions on activation
 * - Forces Proof-of-Work challenge for all anonymous/non-admin visitors
 * - Blocks XML-RPC, anonymous REST API, and new user registration
 */
final class LockdownMode
{
    public static function register(): void
    {
        if (! Options::lockdownModeEnabled()) {
            return;
        }
        add_action('init', [self::class, 'enforce'], -4);
        add_filter('xmlrpc_enabled', '__return_false', 999);
        add_filter('xmlrpc_methods', static fn (): array => [], 999);
        add_filter('pre_option_users_can_register', static fn (): int => 0, 999);
        add_filter('rest_authentication_errors', [self::class, 'lockRest'], 999);
        add_action('admin_notices', [self::class, 'renderAdminBanner']);
    }

    public static function isActive(): bool
    {
        return Options::lockdownModeEnabled();
    }

    /**
     * @return array{active: bool, since: int, sessions_revoked: int}
     */
    public static function activate(int $keepUserId = 0): array
    {
        $now = time();
        Options::setLockdownModeEnabled(true);
        update_option('ariasesu_lockdown_since', $now, false);

        $revoked = 0;
        $users = get_users([
            'fields' => 'ID',
            'number' => 500,
            'meta_key' => 'session_tokens',
            'meta_compare' => 'EXISTS',
        ]);
        foreach ($users as $uid) {
            $uid = (int) $uid;
            if ($keepUserId > 0 && $uid === $keepUserId) {
                continue;
            }
            $manager = \WP_Session_Tokens::get_instance($uid);
            $manager->destroy_all();
            $revoked++;
        }

        RemoteLogger::log('lockdown_enabled', 'critical', 'Emergency Lockdown Mode activated', [
            'actor_id' => $keepUserId,
            'sessions_revoked' => $revoked,
            'ip' => ClientIp::get(),
        ]);
        WebhookNotifier::maybeAlert('high', 'Emergency Lockdown Mode ACTIVATED', [
            'actor_id' => $keepUserId,
            'sessions_revoked' => $revoked,
            'ip' => ClientIp::get(),
        ]);
        delete_transient('ariasesu_score_cache');

        return ['active' => true, 'since' => $now, 'sessions_revoked' => $revoked];
    }

    /**
     * @return array{active: bool, since: int}
     */
    public static function deactivate(int $actorId = 0): array
    {
        Options::setLockdownModeEnabled(false);
        delete_option('ariasesu_lockdown_since');
        RemoteLogger::log('lockdown_disabled', 'notice', 'Emergency Lockdown Mode deactivated', [
            'actor_id' => $actorId,
            'ip' => ClientIp::get(),
        ]);
        delete_transient('ariasesu_score_cache');

        return ['active' => false, 'since' => 0];
    }

    public static function enforce(): void
    {
        if ((defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }
        if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
            status_header(403);
            nocache_headers();
            echo esc_html__('Site is in emergency lockdown mode.', 'aria-security-suite');
            exit;
        }
        if (is_admin() && ! wp_doing_ajax()) {
            return;
        }
        if (function_exists('is_user_logged_in') && is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        if (wp_doing_ajax()) {
            if (! ChallengePage::hasPassed()) {
                status_header(403);
                nocache_headers();
                wp_die(esc_html__('Site is in emergency lockdown mode.', 'aria-security-suite'), '', ['response' => 403]);
            }

            return;
        }
        if (! ChallengePage::hasPassed()) {
            ChallengePage::renderAndExit();
        }
    }

    /**
     * @param \WP_Error|null|true $result
     * @return \WP_Error|null|true
     */
    public static function lockRest($result)
    {
        if (is_wp_error($result) || (function_exists('is_user_logged_in') && is_user_logged_in())) {
            return $result;
        }
        $route = '';
        if (isset($GLOBALS['wp']) && $GLOBALS['wp'] instanceof \WP && ! empty($GLOBALS['wp']->query_vars['rest_route'])) {
            $route = (string) $GLOBALS['wp']->query_vars['rest_route'];
        } elseif (isset($_SERVER['REQUEST_URI'])) {
            $route = sanitize_text_field((string) wp_unslash($_SERVER['REQUEST_URI']));
        }
        // Keep passkey sign-in reachable so admins can still authenticate during lockdown.
        if (strpos($route, '/aria-security-suite/v1/webauthn/login/') !== false) {
            return $result;
        }

        return new \WP_Error(
            'ariasesu_lockdown',
            __('REST API is disabled during emergency lockdown mode.', 'aria-security-suite'),
            ['status' => 403]
        );
    }

    public static function renderAdminBanner(): void
    {
        if (! current_user_can('manage_options')) {
            return;
        }
        $since = (int) get_option('ariasesu_lockdown_since', 0);
        echo '<div class="notice notice-error"><p><strong>';
        echo esc_html__('Aria Emergency Lockdown Mode is ACTIVE.', 'aria-security-suite');
        echo '</strong> ';
        if ($since > 0) {
            echo esc_html(sprintf(__('Active since %s.', 'aria-security-suite'), wp_date('Y-m-d H:i', $since))) . ' ';
        }
        echo '<a href="' . esc_url(admin_url('admin.php?page=aria-security-suite')) . '">';
        echo esc_html__('Manage on Aria Dashboard', 'aria-security-suite');
        echo '</a></p></div>';
    }
}

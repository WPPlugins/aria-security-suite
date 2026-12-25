<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Behavior;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Database\Tables;
use AriaSecuritySuite\Firewall\ChallengePage;
use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Ids\LockoutManager;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

/**
 * Rapid navigation heuristic + privilege escalation detection + optional active defense.
 */
final class BehavioralAnalysis
{
    public static function register(): void
    {
        add_action('template_redirect', [self::class, 'onTemplateRedirect'], 1);
        add_action('set_user_role', [self::class, 'onSetUserRole'], 10, 3);
        add_action('add_user_role', [self::class, 'onAddUserRole'], 10, 2);
        add_action('granted_super_admin', [self::class, 'onGrantedSuperAdmin'], 10, 1);
    }

    public static function onTemplateRedirect(): void
    {
        if (! Options::behavioralAnalysisEnabled()) {
            return;
        }
        if (is_admin() || wp_doing_ajax() || wp_doing_cron()) {
            return;
        }
        if (function_exists('is_user_logged_in') && is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        $ip = ClientIp::get();
        if ($ip === '' || IpAccessList::isAllowlisted($ip)) {
            return;
        }

        // Use dedicated rate table (1-minute window) instead of writing wp_options transients on every page view.
        global $wpdb;
        $bucket = 'nav_' . hash('sha256', $ip);
        $windowStart = (int) floor(time() / 60) * 60;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query(
            $wpdb->prepare(
                'INSERT INTO %i (bucket, window_start, hits, risk_score) VALUES (%s, %d, 1, 0)
                 ON DUPLICATE KEY UPDATE hits = hits + 1',
                Tables::rate(),
                $bucket,
                $windowStart
            )
        );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $hits = (int) $wpdb->get_var(
            $wpdb->prepare(
                'SELECT hits FROM %i WHERE bucket = %s AND window_start = %d',
                Tables::rate(),
                $bucket,
                $windowStart
            )
        );

        $threshold = Options::getRapidNavThreshold();
        if ($hits >= $threshold) {
            $alertKey = 'ariasesu_nav_alert_' . substr(hash('sha256', $ip . '|' . $windowStart), 0, 20);
            if (! get_transient($alertKey)) {
                set_transient($alertKey, '1', 120);
                RemoteLogger::log('rapid_navigation', 'warning', 'Rapid front-end navigation pattern', [
                    'ip' => $ip,
                    'hits_per_min' => $hits,
                    'action' => Options::getBehavioralAction(),
                ]);
                self::notifyApi('rapid_navigation', ['ip' => $ip, 'hits' => $hits]);
                WebhookNotifier::maybeAlert('high', 'Rapid navigation detected', ['ip' => $ip, 'hits' => $hits]);
            }
            $action = Options::getBehavioralAction();
            if ($action === 'temp_ban') {
                LockoutManager::addTempBan($ip, 30 * MINUTE_IN_SECONDS, 'rapid_navigation');
                do_action('ariasesu_ip_banned', $ip, 'rapid_navigation');
                IpAccessList::deny();
            } elseif ($action === 'challenge' && ! ChallengePage::hasPassed()) {
                ChallengePage::renderAndExit();
            }
        }
    }

    /**
     * @param int $userId
     * @param string $role
     * @param string[] $oldRoles
     */
    public static function onSetUserRole($userId, $role, $oldRoles): void
    {
        if (! Options::behavioralAnalysisEnabled()) {
            return;
        }
        $userId = (int) $userId;
        if ($userId <= 0) {
            return;
        }
        $oldRoles = is_array($oldRoles) ? $oldRoles : [];
        $wasAdmin = count(array_intersect($oldRoles, ['administrator', 'super_admin'])) > 0;
        $isAdmin = $role === 'administrator' || $role === 'super_admin';
        if (! $wasAdmin && $isAdmin) {
            $u = get_userdata($userId);
            RemoteLogger::log('privilege_escalation', 'critical', 'User promoted to administrator role', [
                'user_id' => $userId,
                'login' => $u && $u->user_login ? $u->user_login : '',
            ]);
            self::notifyApi('privilege_escalation', [
                'user_id' => $userId,
                'new_role' => $role,
                'old_roles' => $oldRoles,
            ]);
            WebhookNotifier::maybeAlert('high', 'User promoted to administrator', ['user_id' => $userId]);
        }
    }

    /**
     * @param int    $userId
     * @param string $role
     */
    public static function onAddUserRole($userId, $role): void
    {
        self::onSetUserRole((int) $userId, (string) $role, []);
    }

    /**
     * @param int $userId
     */
    public static function onGrantedSuperAdmin($userId): void
    {
        self::onSetUserRole((int) $userId, 'super_admin', []);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function notifyApi(string $type, array $payload): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $client = new Client();
        $client->postJson('/v1/security/behavior', [
            'type' => $type,
            'payload' => $payload,
            'site_url' => home_url(),
        ], 2, 0);
    }
}

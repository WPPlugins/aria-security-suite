<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Behavior;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

/**
 * Rapid navigation heuristic + privilege escalation detection.
 */
final class BehavioralAnalysis
{
    private const NAV_TRANSIENT_PREFIX = 'ariasesu_nav_';

    public static function register(): void
    {
        add_action('template_redirect', [self::class, 'onTemplateRedirect'], 1);
        add_action('set_user_role', [self::class, 'onSetUserRole'], 10, 3);
    }

    public static function onTemplateRedirect(): void
    {
        if (! Options::behavioralAnalysisEnabled()) {
            return;
        }
        if (is_admin() || wp_doing_ajax() || wp_doing_cron()) {
            return;
        }
        $ip = ClientIp::get();
        if ($ip === '') {
            return;
        }
        $key = self::NAV_TRANSIENT_PREFIX . md5($ip);
        $now = microtime(true);
        $hits = get_transient($key);
        $list = [];
        if (is_array($hits)) {
            foreach ($hits as $t) {
                $list[] = (float) $t;
            }
        }
        $list[] = $now;
        $window = 60.0;
        $cutoff = $now - $window;
        $hits = array_values(array_filter($list, static function (float $t) use ($cutoff): bool {
            return $t >= $cutoff;
        }));
        set_transient($key, $hits, 120);
        $threshold = Options::getRapidNavThreshold();
        if (count($hits) >= $threshold) {
            RemoteLogger::log('rapid_navigation', 'warning', 'Rapid front-end navigation pattern', [
                'ip' => $ip,
                'hits_per_min' => count($hits),
            ]);
            self::notifyApi('rapid_navigation', ['ip' => $ip, 'hits' => count($hits)]);
            WebhookNotifier::maybeAlert('high', 'Rapid navigation detected', ['ip' => $ip]);
            delete_transient($key);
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
        ]);
    }
}

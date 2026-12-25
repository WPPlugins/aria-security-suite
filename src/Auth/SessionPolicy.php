<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Enforces maximum concurrent sessions per user and automatic idle session timeout.
 */
final class SessionPolicy
{
    public const ACTIVITY_META = 'ariasesu_session_activity';

    public static function register(): void
    {
        add_action('wp_login', [self::class, 'enforceConcurrentLimit'], 20, 2);
        add_action('init', [self::class, 'enforceIdleTimeout'], 4);
        add_filter('login_message', [self::class, 'idleLoginMessage']);
    }

    public static function enforceConcurrentLimit(string $userLogin, \WP_User $user): void
    {
        unset($userLogin);
        $max = Options::getMaxSessions();
        if ($max < 1) {
            return;
        }
        $sessions = get_user_meta($user->ID, 'session_tokens', true);
        if (! is_array($sessions) || count($sessions) <= $max) {
            return;
        }
        $now = time();
        $trimmed = self::trimSessionsArray($sessions, $max, $now);
        update_user_meta($user->ID, 'session_tokens', $trimmed);
    }

    /**
     * Pure helper: keeps at most $max newest unexpired sessions (exported for unit tests).
     *
     * @param array<string, array<string, mixed>> $sessions
     * @return array<string, array<string, mixed>>
     */
    public static function trimSessionsArray(array $sessions, int $max, int $now): array
    {
        $valid = [];
        foreach ($sessions as $verifier => $data) {
            if (! is_array($data)) {
                continue;
            }
            $exp = (int) ($data['expiration'] ?? 0);
            if ($exp > 0 && $exp <= $now) {
                continue;
            }
            $valid[$verifier] = $data;
        }
        if (count($valid) <= $max) {
            return $valid;
        }
        uasort($valid, static function (array $a, array $b): int {
            return ((int) ($a['login'] ?? 0)) <=> ((int) ($b['login'] ?? 0));
        });

        return array_slice($valid, -$max, null, true);
    }

    public static function enforceIdleTimeout(): void
    {
        $timeoutMin = Options::getIdleTimeoutMinutes();
        if ($timeoutMin < 5 || (defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }
        if (! function_exists('is_user_logged_in') || ! is_user_logged_in()) {
            return;
        }
        $uid = get_current_user_id();
        $token = wp_get_session_token();
        if ($uid < 1 || ! is_string($token) || $token === '') {
            return;
        }
        $key = hash('sha256', $token);
        $map = get_user_meta($uid, self::ACTIVITY_META, true);
        $map = is_array($map) ? $map : [];
        $now = time();
        $timeoutSec = $timeoutMin * MINUTE_IN_SECONDS;

        if (isset($map[$key]) && ($now - (int) $map[$key]) > $timeoutSec) {
            unset($map[$key]);
            update_user_meta($uid, self::ACTIVITY_META, $map);
            RemoteLogger::log('session_idle_logout', 'info', 'Session expired due to inactivity', [
                'user_id' => $uid,
                'timeout_minutes' => $timeoutMin,
            ]);
            wp_logout();
            if (! wp_doing_ajax()) {
                wp_safe_redirect(add_query_arg('ariasesu_idle', '1', wp_login_url()));
                exit;
            }

            return;
        }

        // Throttle writes to at most once every 60 seconds per session.
        if (! isset($map[$key]) || ($now - (int) $map[$key]) >= 60) {
            $map[$key] = $now;
            if (count($map) > 15) {
                $map = array_slice($map, -15, null, true);
            }
            update_user_meta($uid, self::ACTIVITY_META, $map);
        }
    }

    /**
     * @param mixed $message
     */
    public static function idleLoginMessage($message): string
    {
        $out = is_string($message) ? $message : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (isset($_GET['ariasesu_idle']) && (string) $_GET['ariasesu_idle'] === '1') {
            $out .= '<p class="message">' . esc_html__('You were signed out automatically due to inactivity.', 'aria-security-suite') . '</p>';
        }

        return $out;
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Auth;

if (! defined('ABSPATH')) {
    exit;
}

use WP_Session_Tokens;
use WP_REST_Request;
use WP_REST_Response;

final class SessionManager
{
    public static function register(): void
    {
        add_action('rest_api_init', [self::class, 'registerRoutes']);
    }

    public static function registerRoutes(): void
    {
        register_rest_route(
            'aria-security-suite/v1',
            '/sessions',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManage'],
                'callback' => [self::class, 'getSessions'],
            ]
        );

        register_rest_route(
            'aria-security-suite/v1',
            '/sessions/destroy',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManage'],
                'callback' => [self::class, 'destroySession'],
            ]
        );
    }

    public static function canManage(): bool
    {
        if (! is_user_logged_in() || ! current_user_can('manage_options')) {
            return false;
        }
        $nonce = isset($_SERVER['HTTP_X_WP_NONCE']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_X_WP_NONCE'])) : '';

        return wp_verify_nonce($nonce, 'wp_rest') !== false;
    }

    public static function getSessions(WP_REST_Request $request): WP_REST_Response
    {
        $userId = (int) $request->get_param('user_id');
        $all = $request->get_param('all') === '1' || $request->get_param('all') === 'true';
        $currentUser = get_current_user_id();
        $currentSession = wp_get_session_token();
        $currentVerifier = is_string($currentSession) && $currentSession !== '' ? hash('sha256', $currentSession) : '';
        $now = time();

        $userIds = [];
        if ($all) {
            $users = get_users([
                'fields' => 'ID',
                'number' => 200,
                'meta_key' => 'session_tokens',
                'meta_compare' => 'EXISTS',
            ]);
            foreach ($users as $id) {
                $userIds[] = (int) $id;
            }
        } else {
            $userIds[] = $userId > 0 ? $userId : $currentUser;
        }

        $activeSessions = [];
        foreach ($userIds as $uid) {
            if (! self::canManageUser($uid)) {
                continue;
            }
            $user = get_userdata($uid);
            if (! $user) {
                continue;
            }
            $rawSessions = get_user_meta($uid, 'session_tokens', true);
            if (! is_array($rawSessions)) {
                continue;
            }
            foreach ($rawSessions as $verifier => $session) {
                if (! is_string($verifier) || ! is_array($session)) {
                    continue;
                }
                $expiration = isset($session['expiration']) ? (int) $session['expiration'] : 0;
                if ($expiration > 0 && $expiration <= $now) {
                    continue;
                }
                $activeSessions[] = [
                    'user_id' => $uid,
                    'user_login' => $user->user_login,
                    'token_hash' => self::publicSessionId($uid, $verifier),
                    'ip' => isset($session['ip']) ? (string) $session['ip'] : 'Unknown',
                    'ua' => isset($session['ua']) ? (string) $session['ua'] : 'Unknown',
                    'login' => isset($session['login']) ? (int) $session['login'] : 0,
                    'expiration' => $expiration,
                    'is_current' => $uid === $currentUser && $currentVerifier !== '' && hash_equals($currentVerifier, $verifier),
                ];
            }
        }

        return new WP_REST_Response(['sessions' => $activeSessions], 200);
    }

    public static function destroySession(WP_REST_Request $request): WP_REST_Response
    {
        $params = $request->get_json_params();
        $targetHash = isset($params['token_hash']) ? sanitize_text_field((string) $params['token_hash']) : '';
        $userId = isset($params['user_id']) ? (int) $params['user_id'] : get_current_user_id();
        if ($targetHash === '' || $userId < 1) {
            return new WP_REST_Response(['error' => 'Missing token hash'], 400);
        }
        if (! self::canManageUser($userId)) {
            return new WP_REST_Response(['error' => 'Forbidden'], 403);
        }

        $rawSessions = get_user_meta($userId, 'session_tokens', true);
        if (! is_array($rawSessions)) {
            return new WP_REST_Response(['ok' => false], 404);
        }

        $destroyed = false;
        foreach ($rawSessions as $verifier => $session) {
            unset($session);
            if (! is_string($verifier)) {
                continue;
            }
            if (hash_equals(self::publicSessionId($userId, $verifier), $targetHash)) {
                unset($rawSessions[$verifier]);
                $destroyed = true;
                break;
            }
        }

        if ($destroyed) {
            if ($rawSessions === []) {
                delete_user_meta($userId, 'session_tokens');
            } else {
                update_user_meta($userId, 'session_tokens', $rawSessions);
            }
        }

        return new WP_REST_Response(['ok' => $destroyed], $destroyed ? 200 : 404);
    }

    private static function canManageUser(int $userId): bool
    {
        if ($userId === get_current_user_id()) {
            return true;
        }
        if (! current_user_can('edit_user', $userId)) {
            return false;
        }
        if (is_multisite() && ! is_super_admin() && ! is_user_member_of_blog($userId, get_current_blog_id())) {
            return false;
        }

        return true;
    }

    private static function publicSessionId(int $userId, string $verifier): string
    {
        return hash_hmac('sha256', $userId . '|' . $verifier, wp_salt('auth'));
    }
}

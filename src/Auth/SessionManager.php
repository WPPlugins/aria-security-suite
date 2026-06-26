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

        return wp_verify_nonce($nonce, 'wp_rest');
    }

    public static function getSessions(WP_REST_Request $request): WP_REST_Response
    {
        unset($request);
        $manager = WP_Session_Tokens::get_instance(get_current_user_id());
        $sessions = $manager->get_all();

        $activeSessions = [];
        $currentSession = wp_get_session_token();

        foreach ($sessions as $token => $session) {
            $activeSessions[] = [
                'token_hash' => hash('sha256', $token),
                'ip' => $session['ip'] ?? 'Unknown',
                'ua' => $session['ua'] ?? 'Unknown',
                'login' => $session['login'] ?? 0,
                'expiration' => $session['expiration'] ?? 0,
                'is_current' => $token === $currentSession,
            ];
        }

        return new WP_REST_Response(['sessions' => $activeSessions], 200);
    }

    public static function destroySession(WP_REST_Request $request): WP_REST_Response
    {
        $params = $request->get_json_params();
        $targetHash = isset($params['token_hash']) ? sanitize_text_field($params['token_hash']) : '';
        
        if ($targetHash === '') {
            return new WP_REST_Response(['error' => 'Missing token hash'], 400);
        }

        $manager = WP_Session_Tokens::get_instance(get_current_user_id());
        $sessions = $manager->get_all();

        $destroyed = false;
        foreach ($sessions as $token => $session) {
            if (hash('sha256', $token) === $targetHash) {
                $manager->destroy($token);
                $destroyed = true;
                break;
            }
        }

        return new WP_REST_Response(['ok' => $destroyed], $destroyed ? 200 : 404);
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Database\Tables;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Settings\Options;

final class TrafficMonitor
{
    public static function register(): void
    {
        if (! Options::liveTrafficEnabled()) {
            return;
        }

        // We use shutdown to get the final status of the request
        add_action('shutdown', [self::class, 'logRequest'], 9999);
    }

    public static function logRequest(): void
    {
        if ((defined('WP_CLI') && WP_CLI) || wp_doing_cron()) {
            return;
        }
        if (is_admin() && wp_doing_ajax()) {
            // Avoid logging our own ajax polling or WP Heartbeat noise.
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
            $action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? wp_unslash($_REQUEST['action']) : '';
            if (in_array($action, ['ariasesu_wizard_save', 'heartbeat'], true)) {
                return;
            }
        }

        $rawUri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_URI'])) : '';

        // Exclude Aria REST API endpoints from traffic logging (including URL-encoded plain permalinks).
        if (strpos(rawurldecode($rawUri), 'aria-security-suite/v1/') !== false) {
            return;
        }

        $requestUri = self::redactSensitiveUri($rawUri);

        global $wpdb;

        $ip = ClientIp::get();
        $method = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD'])) : 'GET';
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_USER_AGENT'])) : '';
        $status = http_response_code() ?: 200;

        $context = wp_json_encode([
            'method' => $method,
            'uri' => $requestUri,
            'user_agent' => $ua,
            'status' => $status,
            'is_logged_in' => function_exists('is_user_logged_in') && is_user_logged_in(),
        ]);

        // Mark routine traffic rows as synced=1 so high-volume traffic never starves security alert sync.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->insert(
            Tables::events(),
            [
                'created_at' => current_time('mysql', true),
                'event_type' => 'traffic',
                'level' => $status >= 400 ? 'warning' : 'info',
                'ip' => $ip,
                'message' => "{$method} {$requestUri}",
                'context' => $context,
                'synced' => 1,
            ],
            ['%s', '%s', '%s', '%s', '%s', '%s', '%d']
        );
    }

    /**
     * Redact sensitive query parameters (auth tokens, reset keys, honeypot secrets, nonces) before logging.
     */
    public static function redactSensitiveUri(string $uri): string
    {
        $qPos = strpos($uri, '?');
        if ($qPos === false) {
            return $uri;
        }
        $path = substr($uri, 0, $qPos);
        $query = substr($uri, $qPos + 1);
        if ($query === '') {
            return $path;
        }
        parse_str($query, $params);
        if (! is_array($params) || $params === []) {
            return $path;
        }
        $sensitive = ['token', 'key', 'wsec_token', 'nonce', '_wpnonce', 'password', 'pwd', 'pass', 'code', 'sig', 'secret', 'auth', 'rp_key', 'api_key'];
        foreach ($params as $k => $v) {
            $lower = strtolower((string) $k);
            foreach ($sensitive as $needle) {
                if ($lower === $needle || strpos($lower, 'token') !== false || strpos($lower, 'secret') !== false || strpos($lower, 'nonce') !== false || strpos($lower, 'pass') !== false) {
                    $params[$k] = '[REDACTED]';
                    break;
                }
            }
        }

        return $path . '?' . http_build_query($params);
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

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
        if (is_admin() && wp_doing_ajax()) {
            // Avoid logging our own ajax polling to prevent a loop of logs
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
            $action = isset($_REQUEST['action']) ? wp_unslash($_REQUEST['action']) : '';
            if ($action === 'ariasesu_wizard_save') {
                return;
            }
        }
        
        $requestUri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        
        // Exclude live traffic API endpoints from logging
        if (strpos($requestUri, 'aria-security-suite/v1/live-traffic') !== false) {
            return;
        }

        global $wpdb;
        
        $ip = ClientIp::get();
        $method = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET';
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        $status = http_response_code() ?: 200;

        $context = wp_json_encode([
            'method' => $method,
            'uri' => $requestUri,
            'user_agent' => $ua,
            'status' => $status,
            'is_logged_in' => is_user_logged_in(),
        ]);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->insert(
            $wpdb->prefix . 'ariasesu_events',
            [
                'created_at' => current_time('mysql', true),
                'event_type' => 'traffic',
                'level' => $status >= 400 ? 'warning' : 'info',
                'ip' => $ip,
                'message' => "{$method} {$requestUri}",
                'context' => $context,
                'synced' => 0,
            ],
            ['%s', '%s', '%s', '%s', '%s', '%s', '%d']
        );
    }
}

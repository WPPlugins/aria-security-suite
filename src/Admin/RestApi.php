<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Backup\BackupService;
use AriaSecuritySuite\Database\Tables;
use AriaSecuritySuite\Services\QuotaService;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Sync\SettingsSync;

final class RestApi
{
    public static function register(): void
    {
        register_rest_route(
            'aria-security-suite/v1',
            '/threat-map',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'threatMap'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/audit-pdf',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'auditPdf'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/quota/refresh',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'quotaRefresh'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/connection-test',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'connectionTest'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/settings/push-sync',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'settingsPushSync'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/backups/request',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'backupRequest'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/backups/restore',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'backupRestore'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/live-traffic',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'liveTraffic'],
            ]
        );
    }

    public static function canManageWithNonce(): bool
    {
        if (! is_user_logged_in() || ! current_user_can('manage_options')) {
            return false;
        }
        $nonce = isset($_SERVER['HTTP_X_WP_NONCE']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_X_WP_NONCE'])) : '';

        return wp_verify_nonce($nonce, 'wp_rest');
    }

    public static function threatMap(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        if (! Options::isConfigured()) {
            return new \WP_REST_Response(['points' => [], 'error' => 'not_configured'], 200);
        }
        $client = new Client();
        $res = $client->get('/v1/reports/threat-map');
        if ($res['ok'] && is_array($res['body'])) {
            return new \WP_REST_Response($res['body'], 200);
        }

        return new \WP_REST_Response(['points' => [], 'raw' => $res['raw']], 200);
    }

    public static function auditPdf(\WP_REST_Request $request): \WP_REST_Response
    {
        if (! Options::isConfigured()) {
            return new \WP_REST_Response(['error' => 'not_configured'], 400);
        }
        $client = new Client();
        $body = $request->get_json_params();
        if (! is_array($body)) {
            $body = [];
        }
        $body['site_url'] = home_url();
        $res = $client->postJson('/v1/reports/audit-pdf', $body);
        if ($res['ok'] && is_array($res['body'])) {
            return new \WP_REST_Response($res['body'], 200);
        }

        return new \WP_REST_Response(['error' => 'upstream_failed', 'detail' => $res['raw']], 502);
    }

    public static function quotaRefresh(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        QuotaService::refresh();
        $q = QuotaService::getCached();

        return new \WP_REST_Response(['quota' => $q], 200);
    }

    public static function connectionTest(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        if (! Options::isConfigured()) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'not_configured'], 400);
        }
        $client = new Client();
        $res = $client->get('/v1/health');

        return new \WP_REST_Response(
            [
                'ok' => $res['ok'],
                'code' => $res['code'],
                'body' => $res['body'],
            ],
            $res['ok'] ? 200 : 502
        );
    }

    public static function settingsPushSync(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        $res = SettingsSync::pushToApi();
        $ok = ! empty($res['ok']);

        return new \WP_REST_Response(
            [
                'ok' => $ok,
                'body' => $res['body'] ?? null,
                'detail' => $res['raw'] ?? '',
            ],
            $ok ? 200 : 502
        );
    }

    public static function backupRequest(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $scope = 'full';
        if (is_array($params) && isset($params['scope']) && is_string($params['scope'])) {
            $scope = sanitize_key($params['scope']);
        }
        $res = BackupService::requestEncryptedBackup($scope);

        return new \WP_REST_Response($res, ! empty($res['ok']) ? 200 : 502);
    }

    public static function backupRestore(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $id = '';
        if (is_array($params) && isset($params['backup_id']) && is_string($params['backup_id'])) {
            $id = sanitize_text_field($params['backup_id']);
        }
        if ($id === '') {
            return new \WP_REST_Response(['ok' => false, 'error' => 'backup_id_required'], 400);
        }
        $res = BackupService::requestRestore($id);

        return new \WP_REST_Response($res, ! empty($res['ok']) ? 200 : 502);
    }

    public static function liveTraffic(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        global $wpdb;

        $limit = 50;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $results = $wpdb->get_results(
            $wpdb->prepare(
                'SELECT * FROM %i WHERE event_type = %s ORDER BY id DESC LIMIT %d',
                Tables::events(),
                'traffic',
                $limit
            ),
            ARRAY_A
        );

        $events = [];
        $chartData = [
            '2xx' => 0,
            '3xx' => 0,
            '4xx' => 0,
            '5xx' => 0,
        ];

        if (is_array($results)) {
            foreach ($results as $row) {
                $context = json_decode((string) $row['context'], true);
                if (! is_array($context)) {
                    $context = [];
                }
                
                $status = isset($context['status']) ? (int) $context['status'] : 200;
                
                if ($status >= 200 && $status < 300) {
                    $chartData['2xx']++;
                } elseif ($status >= 300 && $status < 400) {
                    $chartData['3xx']++;
                } elseif ($status >= 400 && $status < 500) {
                    $chartData['4xx']++;
                } elseif ($status >= 500) {
                    $chartData['5xx']++;
                }

                $events[] = [
                    'id' => $row['id'],
                    'time' => $row['created_at'],
                    'ip' => $row['ip'],
                    'method' => $context['method'] ?? 'GET',
                    'uri' => $context['uri'] ?? '/',
                    'status' => $status,
                    'user_agent' => $context['user_agent'] ?? '',
                ];
            }
        }

        return new \WP_REST_Response([
            'events' => $events,
            'chart' => $chartData,
        ], 200);
    }
}

<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Auth\TempAccess;
use AriaSecuritySuite\Backup\BackupService;
use AriaSecuritySuite\Backup\LocalBackup;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Database\Tables;
use AriaSecuritySuite\Firewall\LockdownMode;
use AriaSecuritySuite\Firewall\TrustedProxySync;
use AriaSecuritySuite\Hardening\EnvironmentAudit;
use AriaSecuritySuite\Headers\CspReports;
use AriaSecuritySuite\Ids\LockoutManager;
use AriaSecuritySuite\Integrity\ChecksumVerifier;
use AriaSecuritySuite\Integrity\CoreRepair;
use AriaSecuritySuite\Integrity\MalwareScanner;
use AriaSecuritySuite\Integrity\PersistenceAuditor;
use AriaSecuritySuite\Integrity\PluginHealthScanner;
use AriaSecuritySuite\Integrity\Quarantine;
use AriaSecuritySuite\Reporting\LocalExport;
use AriaSecuritySuite\Services\QuotaService;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Settings\SettingsTransfer;
use AriaSecuritySuite\Sync\SettingsSync;
use AriaSecuritySuite\Util\IpMatcher;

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
        register_rest_route(
            'aria-security-suite/v1',
            '/export/events',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'exportEvents'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/export/report',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'exportReport'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/scan/now',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'scanNow'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/checksums/now',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'checksumsNow'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/quarantine/restore',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'quarantineRestore'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/backups/local',
            [
                [
                    'methods' => 'GET',
                    'permission_callback' => [self::class, 'canManageWithNonce'],
                    'callback' => [self::class, 'listLocalBackups'],
                ],
                [
                    'methods' => 'POST',
                    'permission_callback' => [self::class, 'canManageWithNonce'],
                    'callback' => [self::class, 'localBackup'],
                ],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/backups/local/delete',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'deleteLocalBackup'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/settings/export',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'exportSettings'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/settings/import',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'importSettings'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/lockouts',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'getLockouts'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/lockouts/unblock',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'unblockLockout'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/lockouts/ban',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'banLockout'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/temp-access',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'listTempAccess'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/temp-access/create',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'createTempAccess'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/temp-access/revoke',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'revokeTempAccess'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/core/diff',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'coreDiff'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/core/repair',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'coreRepair'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/audit/persistence',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'persistenceAudit'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/audit/persistence/accept',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'persistenceAccept'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/health/environment',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'environmentHealth'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/csp/violations',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'getCspViolations'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/csp/clear',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'clearCspViolations'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/proxies/sync-cf',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'syncCloudflareIps'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/events/search',
            [
                'methods' => 'GET',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'searchEvents'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/lockouts/allow',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'allowlistIp'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/lockdown/toggle',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'toggleLockdown'],
            ]
        );
        register_rest_route(
            'aria-security-suite/v1',
            '/scan/plugin-health',
            [
                'methods' => 'POST',
                'permission_callback' => [self::class, 'canManageWithNonce'],
                'callback' => [self::class, 'scanPluginHealth'],
            ]
        );
    }

    public static function canManageWithNonce(): bool
    {
        if (! is_user_logged_in() || ! current_user_can('manage_options')) {
            return false;
        }
        $nonce = isset($_SERVER['HTTP_X_WP_NONCE']) ? sanitize_text_field(wp_unslash((string) $_SERVER['HTTP_X_WP_NONCE'])) : '';

        return wp_verify_nonce($nonce, 'wp_rest') !== false;
    }

    public static function threatMap(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        if (Options::isConfigured()) {
            $client = new Client();
            $res = $client->get('/v1/reports/threat-map');
            if ($res['ok'] && is_array($res['body']) && ! empty($res['body']['points'])) {
                return new \WP_REST_Response($res['body'], 200);
            }
        }

        return new \WP_REST_Response(['points' => self::localThreatPoints()], 200);
    }

    /**
     * @return list<array{ip: string, type: string, weight: int}>
     */
    private static function localThreatPoints(): array
    {
        $threatTypes = [
            'waf_block',
            'login_failed',
            'honeypot',
            'honeypot_trigger',
            'form_honeypot',
            'ip_blocklist',
            'ip_temp_ban',
            'login_rate_limited',
            'scanner_404',
            'upload_blocked',
            'endpoint_rate',
            'bot_trap',
        ];
        $rows = EventsRepository::recentByTypes($threatTypes, 80);
        $points = [];
        foreach ($rows as $row) {
            $type = (string) ($row['event_type'] ?? '');
            $ip = (string) ($row['ip'] ?? '');
            if ($ip === '') {
                continue;
            }
            $points[] = [
                'ip' => $ip,
                'type' => $type,
                'weight' => 1,
                'time' => (string) ($row['created_at'] ?? ''),
            ];
        }

        return $points;
    }

    public static function auditPdf(\WP_REST_Request $request): \WP_REST_Response
    {
        if (! Options::isConfigured()) {
            return new \WP_REST_Response([
                'html' => LocalExport::auditHtml(),
                'local' => true,
            ], 200);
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

    public static function exportEvents(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        $csv = LocalExport::eventsCsv(500);
        $response = new \WP_REST_Response(['csv' => $csv], 200);
        $response->header('Content-Type', 'application/json');

        return $response;
    }

    public static function exportReport(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(['html' => LocalExport::auditHtml()], 200);
    }

    public static function scanNow(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        MalwareScanner::runScan(true);
        $files = get_option('ariasesu_infected_files', []);
        $dbHits = get_option('ariasesu_db_infections', []);
        $meta = get_option('ariasesu_malware_scan_meta', []);

        return new \WP_REST_Response([
            'ok' => true,
            'files' => is_array($files) ? $files : [],
            'db_infections' => is_array($dbHits) ? $dbHits : [],
            'meta' => is_array($meta) ? $meta : [],
        ], 200);
    }

    public static function checksumsNow(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(ChecksumVerifier::run(true), 200);
    }

    public static function quarantineRestore(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $id = is_array($params) && isset($params['id']) ? sanitize_text_field((string) $params['id']) : '';
        if ($id === '') {
            return new \WP_REST_Response(['ok' => false, 'error' => 'id_required'], 400);
        }

        return new \WP_REST_Response(['ok' => Quarantine::restore($id)], 200);
    }

    public static function localBackup(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(LocalBackup::create(), 200);
    }

    public static function listLocalBackups(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(['backups' => LocalBackup::listDetailed()], 200);
    }

    public static function deleteLocalBackup(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $name = is_array($params) && isset($params['name']) ? sanitize_file_name((string) $params['name']) : '';

        return new \WP_REST_Response(['ok' => $name !== '' && LocalBackup::delete($name)], 200);
    }

    public static function exportSettings(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(['json' => SettingsTransfer::exportJson()], 200);
    }

    public static function importSettings(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $raw = is_array($params) && isset($params['json']) ? (string) $params['json'] : '';

        return new \WP_REST_Response(SettingsTransfer::importJson($raw), 200);
    }

    public static function getLockouts(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(LockoutManager::overview(), 200);
    }

    public static function unblockLockout(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $ip = is_array($params) && isset($params['ip']) ? sanitize_text_field((string) $params['ip']) : '';
        $bucket = is_array($params) && isset($params['bucket']) ? sanitize_text_field((string) $params['bucket']) : '';

        return new \WP_REST_Response(['ok' => LockoutManager::unblock($ip, $bucket)], 200);
    }

    public static function banLockout(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $ip = is_array($params) && isset($params['ip']) ? sanitize_text_field((string) $params['ip']) : '';

        return new \WP_REST_Response(['ok' => LockoutManager::banPermanently($ip)], 200);
    }

    public static function listTempAccess(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(['items' => TempAccess::listActive()], 200);
    }

    public static function createTempAccess(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $role = is_array($params) && isset($params['role']) ? sanitize_key((string) $params['role']) : 'editor';
        $hours = is_array($params) && isset($params['hours']) ? (int) $params['hours'] : 24;
        $note = is_array($params) && isset($params['note']) ? sanitize_text_field((string) $params['note']) : '';

        return new \WP_REST_Response(TempAccess::create($role, $hours, $note), 200);
    }

    public static function revokeTempAccess(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $id = is_array($params) && isset($params['id']) ? sanitize_key((string) $params['id']) : '';

        return new \WP_REST_Response(['ok' => $id !== '' && TempAccess::revoke($id)], 200);
    }

    public static function coreDiff(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $path = is_array($params) && isset($params['path']) ? (string) $params['path'] : '';

        return new \WP_REST_Response(CoreRepair::diff($path), 200);
    }

    public static function coreRepair(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $path = is_array($params) && isset($params['path']) ? (string) $params['path'] : '';

        return new \WP_REST_Response(CoreRepair::repair($path), 200);
    }

    public static function persistenceAudit(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(PersistenceAuditor::runAudit(false), 200);
    }

    public static function persistenceAccept(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(PersistenceAuditor::acceptBaseline(), 200);
    }

    public static function environmentHealth(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(['checks' => EnvironmentAudit::run()], 200);
    }

    public static function getCspViolations(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(['violations' => CspReports::all()], 200);
    }

    public static function clearCspViolations(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);
        CspReports::clear();

        return new \WP_REST_Response(['ok' => true], 200);
    }

    public static function syncCloudflareIps(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(TrustedProxySync::syncCloudflare(), 200);
    }

    public static function searchEvents(\WP_REST_Request $request): \WP_REST_Response
    {
        $result = EventsRepository::search([
            'type' => (string) $request->get_param('type'),
            'level' => (string) $request->get_param('level'),
            'ip' => (string) $request->get_param('ip'),
            'q' => (string) $request->get_param('q'),
            'page' => (int) ($request->get_param('page') ?: 1),
            'per_page' => (int) ($request->get_param('per_page') ?: 25),
        ]);

        return new \WP_REST_Response($result, 200);
    }

    public static function allowlistIp(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $ip = is_array($params) && isset($params['ip']) ? sanitize_text_field((string) $params['ip']) : '';
        $parsed = IpMatcher::parseList($ip);
        if ($parsed === []) {
            return new \WP_REST_Response(['ok' => false, 'error' => 'invalid_ip'], 400);
        }
        $list = Options::getIpAllowlist();
        $list[] = $parsed[0];
        Options::setIpAllowlist(array_values(array_unique($list)));
        LockoutManager::unblock($parsed[0]);

        return new \WP_REST_Response(['ok' => true, 'ip' => $parsed[0]], 200);
    }

    public static function toggleLockdown(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $enable = is_array($params) && array_key_exists('enable', $params)
            ? (bool) $params['enable']
            : ! LockdownMode::isActive();
        $actorId = get_current_user_id();
        $res = $enable ? LockdownMode::activate($actorId) : LockdownMode::deactivate($actorId);

        return new \WP_REST_Response($res, 200);
    }

    public static function scanPluginHealth(\WP_REST_Request $request): \WP_REST_Response
    {
        unset($request);

        return new \WP_REST_Response(PluginHealthScanner::run(true), 200);
    }
}

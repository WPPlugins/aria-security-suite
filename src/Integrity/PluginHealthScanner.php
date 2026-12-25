<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

/**
 * Standalone, free opt-in scanner using WPVulnerability API and WordPress.org Plugins API
 * to detect known plugin CVEs, closed/removed plugins, and abandoned plugins (>2 years unmaintained).
 */
final class PluginHealthScanner
{
    private const REPORT_OPTION = 'ariasesu_plugin_health_report';
    private const ABANDONED_DAYS = 730;

    public static function register(): void
    {
        add_action('ariasesu_cron_integrity', [self::class, 'maybeScheduledRun'], 30);
    }

    public static function maybeScheduledRun(): void
    {
        if (! Options::freeVulnScannerEnabled()) {
            return;
        }
        self::run(false);
    }

    /**
     * @return array{checked_at: int, total_plugins: int, vulnerable: list<array<string, mixed>>, closed: list<array<string, string>>, abandoned: list<array<string, string>>}
     */
    public static function run(bool $force = false): array
    {
        if (! $force && ! Options::freeVulnScannerEnabled()) {
            $cached = get_option(self::REPORT_OPTION, []);
            if (is_array($cached) && isset($cached['checked_at'])) {
                return $cached;
            }

            return ['checked_at' => 0, 'total_plugins' => 0, 'vulnerable' => [], 'closed' => [], 'abandoned' => []];
        }

        if (! function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugins = get_plugins();
        $started = microtime(true);
        $isCli = defined('WP_CLI') && WP_CLI;

        $vulnerable = [];
        $closed = [];
        $abandoned = [];
        $checkedCount = 0;

        foreach ($plugins as $file => $data) {
            if (! $isCli && (microtime(true) - $started) > 25.0) {
                break;
            }
            $slug = dirname((string) $file);
            if ($slug === '.' || $slug === '' || ! preg_match('/^[a-z0-9_-]+$/i', $slug)) {
                continue;
            }
            $version = (string) ($data['Version'] ?? '');
            $name = (string) ($data['Name'] ?? $slug);
            $checkedCount++;

            // 1. Check WPVulnerability API (free, no key, cached 12h per slug).
            $vulns = self::fetchWpvuln($slug);
            foreach ($vulns as $v) {
                if ($version !== '' && self::versionMatchesRange($version, $v['operator'] ?? [])) {
                    $vulnerable[] = [
                        'slug' => $slug,
                        'name' => $name,
                        'version' => $version,
                        'title' => (string) ($v['name'] ?? 'Vulnerability'),
                        'cve' => (string) ($v['cve'] ?? ''),
                    ];
                }
            }

            // 2. Check WordPress.org Plugins API for closed or abandoned plugins (cached 24h per slug).
            $info = self::fetchWpOrgInfo($slug);
            if ($info !== null) {
                if (! empty($info['closed'])) {
                    $closed[] = [
                        'slug' => $slug,
                        'name' => $name,
                        'reason' => (string) ($info['reason'] ?? 'closed'),
                    ];
                } elseif (! empty($info['last_updated'])) {
                    $ts = strtotime((string) $info['last_updated']);
                    if ($ts !== false && (time() - $ts) > self::ABANDONED_DAYS * DAY_IN_SECONDS) {
                        $abandoned[] = [
                            'slug' => $slug,
                            'name' => $name,
                            'last_updated' => gmdate('Y-m-d', $ts),
                        ];
                    }
                }
            }
        }

        $report = [
            'checked_at' => time(),
            'total_plugins' => $checkedCount,
            'vulnerable' => $vulnerable,
            'closed' => $closed,
            'abandoned' => $abandoned,
        ];
        update_option(self::REPORT_OPTION, $report, false);

        if ($vulnerable !== [] || $closed !== []) {
            RemoteLogger::log('plugin_health_alert', 'warning', 'Vulnerable or closed plugins detected', [
                'vulnerable' => count($vulnerable),
                'closed' => count($closed),
                'abandoned' => count($abandoned),
            ]);
            if ($vulnerable !== []) {
                WebhookNotifier::maybeAlert('high', 'Vulnerable WordPress plugins detected', [
                    'count' => count($vulnerable),
                    'plugins' => array_slice(array_column($vulnerable, 'slug'), 0, 10),
                ]);
            }
        }

        return $report;
    }

    /**
     * Pure version range matcher for WPVulnerability operator objects (exported for unit tests).
     *
     * @param array<string, mixed> $operator
     */
    public static function versionMatchesRange(string $installedVersion, array $operator): bool
    {
        $minVer = isset($operator['min_version']) && is_string($operator['min_version']) ? trim($operator['min_version']) : '';
        $minOp = isset($operator['min_operator']) && is_string($operator['min_operator']) ? strtolower($operator['min_operator']) : 'ge';
        $maxVer = isset($operator['max_version']) && is_string($operator['max_version']) ? trim($operator['max_version']) : '';
        $maxOp = isset($operator['max_operator']) && is_string($operator['max_operator']) ? strtolower($operator['max_operator']) : 'le';

        if ($minVer === '' && $maxVer === '') {
            return ! empty($operator['unfixed']);
        }
        $opMap = ['lt' => '<', 'le' => '<=', 'gt' => '>', 'ge' => '>=', 'eq' => '=='];
        if ($minVer !== '') {
            $cmp = $opMap[$minOp] ?? '>=';
            if (! version_compare($installedVersion, $minVer, $cmp)) {
                return false;
            }
        }
        if ($maxVer !== '') {
            $cmp = $opMap[$maxOp] ?? '<=';
            if (! version_compare($installedVersion, $maxVer, $cmp)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private static function fetchWpvuln(string $slug): array
    {
        $key = 'ariasesu_wpv_' . md5($slug);
        $cached = get_transient($key);
        if (is_array($cached)) {
            return $cached;
        }
        $res = wp_safe_remote_get('https://www.wpvulnerability.net/plugin/' . rawurlencode($slug) . '/', [
            'timeout' => 5,
            'redirection' => 2,
        ]);
        $out = [];
        if (! is_wp_error($res) && (int) wp_remote_retrieve_response_code($res) === 200) {
            $body = json_decode((string) wp_remote_retrieve_body($res), true);
            $list = is_array($body) && isset($body['data']['vulnerability']) && is_array($body['data']['vulnerability'])
                ? $body['data']['vulnerability']
                : [];
            foreach ($list as $item) {
                if (! is_array($item)) {
                    continue;
                }
                $cve = '';
                if (! empty($item['source']) && is_array($item['source'])) {
                    foreach ($item['source'] as $src) {
                        if (is_array($src) && ! empty($src['id']) && stripos((string) $src['id'], 'CVE-') === 0) {
                            $cve = (string) $src['id'];
                            break;
                        }
                    }
                }
                $out[] = [
                    'name' => (string) ($item['name'] ?? 'Vulnerability'),
                    'cve' => $cve,
                    'operator' => is_array($item['operator'] ?? null) ? $item['operator'] : [],
                ];
            }
        }
        set_transient($key, $out, 12 * HOUR_IN_SECONDS);

        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function fetchWpOrgInfo(string $slug): ?array
    {
        $key = 'ariasesu_wporg_' . md5($slug);
        $cached = get_transient($key);
        if (is_array($cached)) {
            return $cached;
        }
        $url = add_query_arg(
            ['action' => 'plugin_information', 'slug' => $slug],
            'https://api.wordpress.org/plugins/info/1.2/'
        );
        $res = wp_safe_remote_get($url, ['timeout' => 5, 'redirection' => 2]);
        if (is_wp_error($res)) {
            return null;
        }
        $body = json_decode((string) wp_remote_retrieve_body($res), true);
        if (! is_array($body)) {
            return null;
        }
        $out = [
            'closed' => (isset($body['error']) && $body['error'] === 'closed') || ! empty($body['closed']),
            'reason' => (string) ($body['reason_text'] ?? $body['description'] ?? 'closed'),
            'last_updated' => (string) ($body['last_updated'] ?? ''),
        ];
        set_transient($key, $out, DAY_IN_SECONDS);

        return $out;
    }
}

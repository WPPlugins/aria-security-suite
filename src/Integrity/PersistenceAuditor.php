<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Integrity;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Reporting\WebhookNotifier;

/**
 * Detects rogue administrator accounts (created directly in DB), suspicious MU-plugins,
 * WordPress Drop-ins, and unknown scheduled WP-Cron hooks.
 */
final class PersistenceAuditor
{
    private const BASELINE_OPTION = 'ariasesu_persistence_baseline';
    private const REPORT_OPTION = 'ariasesu_persistence_report';

    private const KNOWN_DROPINS = [
        'advanced-cache.php',
        'db.php',
        'db-error.php',
        'install.php',
        'maintenance.php',
        'object-cache.php',
        'php-error.php',
        'fatal-error-handler.php',
        'sunrise.php',
        'blog-deleted.php',
        'blog-inactive.php',
        'blog-suspended.php',
    ];

    public static function register(): void
    {
        add_action('ariasesu_cron_integrity', [self::class, 'runAudit'], 20);
    }

    /**
     * @param bool $notify Whether to persist report and fire alerts (pass false for read-only GET/Ability reads).
     * @return array<string, mixed>
     */
    public static function runAudit(bool $notify = true): array
    {
        $current = self::collectSnapshot();
        $baseline = get_option(self::BASELINE_OPTION, null);

        if (! is_array($baseline)) {
            if ($notify) {
                update_option(self::BASELINE_OPTION, $current, false);
            }
            $baseline = $current;
        }

        $rogueAdmins = [];
        $baseAdminIds = array_map('intval', array_keys($baseline['admins'] ?? []));
        foreach ($current['admins'] as $uid => $login) {
            if (! in_array((int) $uid, $baseAdminIds, true)) {
                $rogueAdmins[] = ['id' => (int) $uid, 'login' => (string) $login];
            }
        }

        $changedMu = [];
        $baseMu = is_array($baseline['mu_plugins'] ?? null) ? $baseline['mu_plugins'] : [];
        foreach ($current['mu_plugins'] as $file => $hash) {
            if (! isset($baseMu[$file]) || ! hash_equals((string) $baseMu[$file], (string) $hash)) {
                $changedMu[] = $file;
            }
        }
        foreach ($baseMu as $file => $_hash) {
            if (! isset($current['mu_plugins'][$file])) {
                $changedMu[] = $file . ' (removed)';
            }
        }

        $changedDropins = [];
        $baseDropins = is_array($baseline['dropins'] ?? null) ? $baseline['dropins'] : [];
        foreach ($current['dropins'] as $file => $hash) {
            if (! isset($baseDropins[$file]) || ! hash_equals((string) $baseDropins[$file], (string) $hash)) {
                $changedDropins[] = $file;
            }
        }
        foreach ($baseDropins as $file => $_hash) {
            if (! isset($current['dropins'][$file])) {
                $changedDropins[] = $file . ' (removed)';
            }
        }

        $newCrons = [];
        $baseCrons = is_array($baseline['cron_hooks'] ?? null) ? $baseline['cron_hooks'] : [];
        foreach ($current['cron_hooks'] as $hook) {
            if (! in_array($hook, $baseCrons, true)) {
                $newCrons[] = $hook;
            }
        }

        $report = [
            'checked_at' => time(),
            'admins' => $current['admins'],
            'rogue_admins' => $rogueAdmins,
            'mu_plugins' => array_keys($current['mu_plugins']),
            'changed_mu_plugins' => $changedMu,
            'dropins' => array_keys($current['dropins']),
            'changed_dropins' => $changedDropins,
            'cron_count' => count($current['cron_hooks']),
            'new_cron_hooks' => $newCrons,
        ];

        if ($notify) {
            update_option(self::REPORT_OPTION, $report, false);

            if ($rogueAdmins !== []) {
                RemoteLogger::log('rogue_admin', 'critical', 'Unrecognized administrator account detected', [
                    'admins' => $rogueAdmins,
                ]);
                WebhookNotifier::maybeAlert('high', 'Unrecognized administrator account detected', [
                    'admins' => $rogueAdmins,
                ]);
            }
            if ($changedMu !== [] || $changedDropins !== []) {
                RemoteLogger::log('persistence_change', 'warning', 'MU-plugin or Drop-in change detected', [
                    'mu_plugins' => $changedMu,
                    'dropins' => $changedDropins,
                ]);
            }
        }

        return $report;
    }

    /**
     * Accepts the current state as the new trusted baseline.
     *
     * @return array<string, mixed>
     */
    public static function acceptBaseline(): array
    {
        $snap = self::collectSnapshot();
        update_option(self::BASELINE_OPTION, $snap, false);

        return self::runAudit();
    }

    /**
     * @return array{admins: array<int, string>, mu_plugins: array<string, string>, dropins: array<string, string>, cron_hooks: list<string>}
     */
    private static function collectSnapshot(): array
    {
        $admins = [];
        $users = get_users(['role' => 'administrator', 'fields' => ['ID', 'user_login'], 'number' => 500]);
        foreach ($users as $u) {
            $admins[(int) $u->ID] = (string) $u->user_login;
        }
        if (is_multisite() && function_exists('get_super_admins')) {
            foreach ((array) get_super_admins() as $saLogin) {
                $sa = get_user_by('login', (string) $saLogin);
                if ($sa instanceof \WP_User) {
                    $admins[(int) $sa->ID] = (string) $sa->user_login;
                }
            }
        }

        $muPlugins = [];
        $muDir = defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
        if (is_dir($muDir)) {
            $files = glob(trailingslashit($muDir) . '*.php') ?: [];
            foreach ($files as $f) {
                $sha = @hash_file('sha256', $f);
                if (is_string($sha)) {
                    $muPlugins[basename($f)] = $sha;
                }
            }
        }

        $dropins = [];
        foreach (self::KNOWN_DROPINS as $name) {
            $path = trailingslashit(WP_CONTENT_DIR) . $name;
            if (is_file($path) && is_readable($path)) {
                $sha = @hash_file('sha256', $path);
                if (is_string($sha)) {
                    $dropins[$name] = $sha;
                }
            }
        }

        $cronHooks = [];
        if (function_exists('_get_cron_array')) {
            $crons = _get_cron_array();
            if (is_array($crons)) {
                foreach ($crons as $hooks) {
                    if (! is_array($hooks)) {
                        continue;
                    }
                    foreach (array_keys($hooks) as $hookName) {
                        $cronHooks[] = (string) $hookName;
                    }
                }
            }
        }
        $cronHooks = array_values(array_unique($cronHooks));
        sort($cronHooks);

        return [
            'admins' => $admins,
            'mu_plugins' => $muPlugins,
            'dropins' => $dropins,
            'cron_hooks' => $cronHooks,
        ];
    }
}

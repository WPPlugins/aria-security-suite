<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Cli;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Admin\SecurityScore;
use AriaSecuritySuite\Auth\TempAccess;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Firewall\LockdownMode;
use AriaSecuritySuite\Hardening\EnvironmentAudit;
use AriaSecuritySuite\Ids\LockoutManager;
use AriaSecuritySuite\Integrity\ChecksumVerifier;
use AriaSecuritySuite\Integrity\CoreRepair;
use AriaSecuritySuite\Integrity\MalwareScanner;
use AriaSecuritySuite\Integrity\PersistenceAuditor;
use AriaSecuritySuite\Integrity\PluginHealthScanner;
use AriaSecuritySuite\Reporting\LocalExport;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Settings\SettingsTransfer;
use AriaSecuritySuite\Util\IpMatcher;

/**
 * WP-CLI: wp aria <command>
 */
final class Commands
{
    public static function register(): void
    {
        if (! defined('WP_CLI') || ! WP_CLI || ! class_exists('\WP_CLI')) {
            return;
        }
        \WP_CLI::add_command('aria', self::class);
    }

    /**
     * Show the local security score.
     *
     * ## EXAMPLES
     *
     *     wp aria score
     */
    public function score(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        $data = SecurityScore::calculate();
        \WP_CLI::log(sprintf('Score: %d / %d  Grade: %s', $data['score'], $data['max_score'], $data['grade']));
        foreach ($data['recommendations'] as $rec) {
            \WP_CLI::log(' - ' . $rec);
        }
    }

    /**
     * Run the heuristic malware scanner.
     *
     * ## EXAMPLES
     *
     *     wp aria scan
     */
    public function scan(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        MalwareScanner::runScan(true);
        $files = get_option('ariasesu_infected_files', []);
        $dbHits = get_option('ariasesu_db_infections', []);
        $count = is_array($files) ? count($files) : 0;
        $dbCount = is_array($dbHits) ? count($dbHits) : 0;
        if (is_array($files)) {
            foreach ($files as $f) {
                \WP_CLI::log(' [file] ' . (string) $f);
            }
        }
        if (is_array($dbHits)) {
            foreach ($dbHits as $h) {
                if (is_array($h)) {
                    \WP_CLI::log(' [db] ' . (string) ($h['type'] ?? 'record') . ' #' . (int) ($h['id'] ?? 0));
                }
            }
        }
        if ($count > 0 || $dbCount > 0) {
            \WP_CLI::warning(sprintf('Scan finished. Suspicious files: %d | Suspicious DB records: %d', $count, $dbCount));
        } else {
            \WP_CLI::success('Scan finished. No suspicious files or DB records found.');
        }
    }

    /**
     * Compare core/plugin files with WordPress.org checksums.
     *
     * ## EXAMPLES
     *
     *     wp aria checksums
     */
    public function checksums(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        $result = ChecksumVerifier::run(true);
        \WP_CLI::log(sprintf('Checked: %d  Mismatches: %d', $result['checked'], count($result['mismatches'])));
        foreach ($result['mismatches'] as $row) {
            \WP_CLI::log(' - ' . ($row['path'] ?? ''));
        }
    }

    /**
     * Add or remove an IP from the local blocklist.
     *
     * ## OPTIONS
     *
     * <action>
     * : add or remove
     *
     * <ip>
     * : IP or CIDR
     *
     * ## EXAMPLES
     *
     *     wp aria ban add 203.0.113.10
     *     wp aria ban remove 203.0.113.10
     */
    public function ban(array $args, array $assocArgs): void
    {
        unset($assocArgs);
        $action = isset($args[0]) ? sanitize_key((string) $args[0]) : '';
        $ip = isset($args[1]) ? sanitize_text_field((string) $args[1]) : '';
        if ($ip === '' || ! in_array($action, ['add', 'remove'], true)) {
            \WP_CLI::error('Usage: wp aria ban <add|remove> <ip-or-cidr>');
        }
        $list = Options::getIpBlocklist();
        if ($action === 'add') {
            $parsed = IpMatcher::parseList($ip);
            if ($parsed === []) {
                \WP_CLI::error('Invalid IP address or CIDR range: ' . $ip);
            }
            $list[] = $parsed[0];
            $list = array_values(array_unique($list));
            Options::setIpBlocklist($list);
            \WP_CLI::success('Added to blocklist.');
            return;
        }
        $parsed = IpMatcher::parseList($ip);
        if ($parsed === []) {
            \WP_CLI::error('Invalid IP address or CIDR range: ' . $ip);
        }
        $target = $parsed[0];
        $targetBin = IpMatcher::isValidIp($target) ? @inet_pton($target) : false;
        $before = count($list);
        $list = array_values(array_filter($list, static function ($item) use ($target, $targetBin): bool {
            $s = (string) $item;
            if ($s === $target) {
                return false;
            }
            if ($targetBin !== false && IpMatcher::isValidIp($s)) {
                $itemBin = @inet_pton($s);
                if ($itemBin !== false && strlen($itemBin) === strlen($targetBin) && hash_equals($itemBin, $targetBin)) {
                    return false;
                }
            }

            return true;
        }));
        if (count($list) === $before) {
            \WP_CLI::warning('Entry was not found in blocklist: ' . $target);

            return;
        }
        Options::setIpBlocklist($list);
        \WP_CLI::success('Removed from blocklist.');
    }

    /**
     * Export recent events as CSV to STDOUT.
     *
     * ## EXAMPLES
     *
     *     wp aria export > events.csv
     */
    public function export(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        echo LocalExport::eventsCsv(500);
    }

    /**
     * Show recent event counts.
     *
     * ## EXAMPLES
     *
     *     wp aria events
     */
    public function events(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        $counts = EventsRepository::countsByTypeSince(time() - DAY_IN_SECONDS);
        if ($counts === []) {
            \WP_CLI::log('No events in the last 24 hours.');
            return;
        }
        foreach ($counts as $type => $total) {
            \WP_CLI::log($type . ': ' . $total);
        }
    }

    /**
     * Run the environment & file permissions audit.
     *
     * ## EXAMPLES
     *
     *     wp aria health
     */
    public function health(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        foreach (EnvironmentAudit::run() as $check) {
            \WP_CLI::log(sprintf('[%s] %s — %s', strtoupper($check['status']), $check['label'], $check['detail']));
        }
    }

    /**
     * Show active temporary bans, rate buckets, and blocklist entries.
     *
     * ## EXAMPLES
     *
     *     wp aria lockouts
     */
    public function lockouts(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        $ov = LockoutManager::overview();
        \WP_CLI::log('Temporary bans: ' . count($ov['temp_bans']));
        foreach ($ov['temp_bans'] as $b) {
            \WP_CLI::log(sprintf(' - %s (%s, expires %s)', $b['ip'], $b['reason'], gmdate('Y-m-d H:i:s', (int) $b['expires_at'])));
        }
        \WP_CLI::log('Active rate buckets: ' . count($ov['rate_buckets']));
        \WP_CLI::log('Permanent blocklist: ' . count($ov['blocklist']));
    }

    /**
     * Unblock an IP across temporary bans, blocklist, and rate buckets.
     *
     * ## OPTIONS
     *
     * <ip>
     * : IP address to unblock.
     *
     * ## EXAMPLES
     *
     *     wp aria unblock 203.0.113.10
     */
    public function unblock(array $args, array $assocArgs): void
    {
        unset($assocArgs);
        $ip = isset($args[0]) ? sanitize_text_field((string) $args[0]) : '';
        if ($ip === '') {
            \WP_CLI::error('Usage: wp aria unblock <ip>');
        }
        LockoutManager::unblock($ip);
        \WP_CLI::success('Cleared lockouts for ' . $ip);
    }

    /**
     * Run persistence & rogue administrator audit.
     *
     * ## OPTIONS
     *
     * [--accept]
     * : Accept the current state as the trusted baseline.
     *
     * ## EXAMPLES
     *
     *     wp aria persistence
     *     wp aria persistence --accept
     */
    public function persistence(array $args, array $assocArgs): void
    {
        unset($args);
        $report = ! empty($assocArgs['accept']) ? PersistenceAuditor::acceptBaseline() : PersistenceAuditor::runAudit();
        \WP_CLI::log('Administrators: ' . implode(', ', array_values((array) ($report['admins'] ?? []))));
        \WP_CLI::log('Rogue admins: ' . count((array) ($report['rogue_admins'] ?? [])));
        \WP_CLI::log('Changed MU-plugins: ' . count((array) ($report['changed_mu_plugins'] ?? [])));
        \WP_CLI::log('Changed Drop-ins: ' . count((array) ($report['changed_dropins'] ?? [])));
        \WP_CLI::log('New WP-Cron hooks: ' . count((array) ($report['new_cron_hooks'] ?? [])));
    }

    /**
     * Manage temporary support access accounts.
     *
     * ## OPTIONS
     *
     * <action>
     * : list, create, or revoke
     *
     * [<id>]
     * : Record ID for revoke
     *
     * [--role=<role>]
     * : Role for create (default: editor)
     *
     * [--hours=<hours>]
     * : Duration in hours (default: 24)
     *
     * [--note=<note>]
     * : Optional note
     *
     * ## EXAMPLES
     *
     *     wp aria temp-access list
     *     wp aria temp-access create --role=administrator --hours=12 --note="Ticket 42"
     *     wp aria temp-access revoke ta_1234abcd
     *
     * @subcommand temp-access
     */
    public function temp_access(array $args, array $assocArgs): void
    {
        $action = isset($args[0]) ? sanitize_key((string) $args[0]) : 'list';
        if ($action === 'create') {
            $res = TempAccess::create(
                (string) ($assocArgs['role'] ?? 'editor'),
                (int) ($assocArgs['hours'] ?? 24),
                (string) ($assocArgs['note'] ?? '')
            );
            if (! $res['ok']) {
                \WP_CLI::error((string) ($res['error'] ?? 'Failed'));
            }
            \WP_CLI::success('Created ' . $res['user_login'] . ' (' . $res['id'] . ')');
            \WP_CLI::log('Login URL: ' . $res['url']);

            return;
        }
        if ($action === 'revoke') {
            $id = isset($args[1]) ? sanitize_key((string) $args[1]) : '';
            if ($id === '' || ! TempAccess::revoke($id)) {
                \WP_CLI::error('Could not revoke temporary access ID.');
            }
            \WP_CLI::success('Revoked ' . $id);

            return;
        }
        foreach (TempAccess::listActive() as $item) {
            \WP_CLI::log(sprintf('%s | %s (%s) | expires %s | uses %d', $item['id'], $item['user_login'], $item['role'], gmdate('Y-m-d H:i', (int) $item['expires_at']), (int) $item['uses']));
        }
    }

    /**
     * Repair a modified WordPress core file from official WordPress.org source (MD5-verified).
     *
     * ## OPTIONS
     *
     * <path>
     * : Relative core file path (e.g. wp-includes/version.php).
     *
     * ## EXAMPLES
     *
     *     wp aria repair wp-includes/version.php
     */
    public function repair(array $args, array $assocArgs): void
    {
        unset($assocArgs);
        $path = isset($args[0]) ? (string) $args[0] : '';
        $res = CoreRepair::repair($path);
        if (! $res['ok']) {
            \WP_CLI::error('Repair failed: ' . (string) ($res['error'] ?? 'unknown'));
        }
        \WP_CLI::success('Repaired ' . (string) ($res['path'] ?? $path));
    }

    /**
     * Export or import Aria Security Suite JSON settings.
     *
     * ## OPTIONS
     *
     * <action>
     * : export or import
     *
     * [<file>]
     * : Path to JSON file when importing
     *
     * ## EXAMPLES
     *
     *     wp aria settings export > aria-settings.json
     *     wp aria settings import aria-settings.json
     */
    public function settings(array $args, array $assocArgs): void
    {
        unset($assocArgs);
        $action = isset($args[0]) ? sanitize_key((string) $args[0]) : 'export';
        if ($action === 'export') {
            echo SettingsTransfer::exportJson() . "\n";

            return;
        }
        if ($action === 'import') {
            $file = isset($args[1]) ? (string) $args[1] : '';
            if ($file === '' || ! is_file($file)) {
                \WP_CLI::error('Specify a readable JSON file.');
            }
            $raw = file_get_contents($file);
            $res = SettingsTransfer::importJson(is_string($raw) ? $raw : '');
            if (! $res['ok']) {
                \WP_CLI::error('Import failed: ' . (string) ($res['error'] ?? 'invalid'));
            }
            \WP_CLI::success('Imported ' . (int) $res['imported'] . ' settings.');

            return;
        }
        \WP_CLI::error('Usage: wp aria settings <export|import> [<file>]');
    }

    /**
     * Toggle or inspect Emergency Lockdown Mode.
     *
     * ## OPTIONS
     *
     * <action>
     * : status, on, or off
     *
     * ## EXAMPLES
     *
     *     wp aria lockdown status
     *     wp aria lockdown on
     *     wp aria lockdown off
     */
    public function lockdown(array $args, array $assocArgs): void
    {
        unset($assocArgs);
        $action = isset($args[0]) ? sanitize_key((string) $args[0]) : 'status';
        if ($action === 'on') {
            $res = LockdownMode::activate(0);
            \WP_CLI::success('Lockdown Mode ACTIVE. Sessions revoked: ' . (int) $res['sessions_revoked']);

            return;
        }
        if ($action === 'off') {
            LockdownMode::deactivate(0);
            \WP_CLI::success('Lockdown Mode deactivated.');

            return;
        }
        \WP_CLI::log('Lockdown Mode: ' . (LockdownMode::isActive() ? 'ACTIVE' : 'off'));
    }

    /**
     * Run the standalone free vulnerability & abandoned plugin scan.
     *
     * ## EXAMPLES
     *
     *     wp aria plugin-health
     *
     * @subcommand plugin-health
     */
    public function plugin_health(array $args, array $assocArgs): void
    {
        unset($args, $assocArgs);
        $rep = PluginHealthScanner::run(true);
        \WP_CLI::log(sprintf(
            'Checked: %d | Vulnerable: %d | Closed: %d | Abandoned (>2y): %d',
            (int) $rep['total_plugins'],
            count($rep['vulnerable']),
            count($rep['closed']),
            count($rep['abandoned'])
        ));
    }
}

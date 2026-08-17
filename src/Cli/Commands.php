<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Cli;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Admin\SecurityScore;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Integrity\ChecksumVerifier;
use AriaSecuritySuite\Integrity\MalwareScanner;
use AriaSecuritySuite\Reporting\LocalExport;
use AriaSecuritySuite\Settings\Options;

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
        MalwareScanner::runScan();
        $files = get_option('ariasesu_infected_files', []);
        $count = is_array($files) ? count($files) : 0;
        \WP_CLI::success(sprintf('Scan finished. Suspicious files: %d', $count));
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
        $result = ChecksumVerifier::run();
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
            $list[] = $ip;
            $list = array_values(array_unique($list));
            Options::setIpBlocklist($list);
            \WP_CLI::success('Added to blocklist.');
            return;
        }
        $list = array_values(array_filter($list, static function ($item) use ($ip) {
            return (string) $item !== $ip;
        }));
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
}

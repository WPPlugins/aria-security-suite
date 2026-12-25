<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Reporting;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Admin\SecurityScore;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Settings\Options;

/**
 * Weekly security digest emailed to the site admin.
 */
final class EmailDigest
{
    public static function register(): void
    {
        add_action('ariasesu_cron_email_digest', [self::class, 'send']);
        add_action('init', [self::class, 'syncSchedule'], 20);
    }

    public static function syncSchedule(): void
    {
        $should = Options::emailDigestEnabled();
        $next = wp_next_scheduled('ariasesu_cron_email_digest');
        if ($should && ! $next) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'weekly', 'ariasesu_cron_email_digest');
        } elseif (! $should && $next) {
            wp_clear_scheduled_hook('ariasesu_cron_email_digest');
        }
    }

    public static function send(): void
    {
        if (! Options::emailDigestEnabled()) {
            return;
        }
        $to = (string) get_option('admin_email');
        if (! is_email($to)) {
            return;
        }
        $since = time() - WEEK_IN_SECONDS;
        $counts = EventsRepository::countsByTypeSince($since);
        $score = SecurityScore::calculate();
        $lines = [];
        $lines[] = sprintf(
            /* translators: 1: score, 2: grade */
            __('Security score: %1$d / 100 (grade %2$s)', 'aria-security-suite'),
            $score['score'],
            $score['grade']
        );
        $lines[] = '';
        $lines[] = __('Events in the last 7 days:', 'aria-security-suite');
        if ($counts === []) {
            $lines[] = __('No events recorded.', 'aria-security-suite');
        } else {
            foreach ($counts as $type => $total) {
                $lines[] = sprintf('- %s: %d', $type, $total);
            }
        }
        $infected = get_option('ariasesu_infected_files', []);
        if (is_array($infected) && $infected !== []) {
            $lines[] = '';
            $lines[] = sprintf(
                /* translators: %d: file count */
                __('Suspicious files: %d', 'aria-security-suite'),
                count($infected)
            );
        }
        $dbHits = get_option('ariasesu_db_infections', []);
        if (is_array($dbHits) && $dbHits !== []) {
            $lines[] = sprintf(
                /* translators: %d: DB record count */
                __('Suspicious database records: %d', 'aria-security-suite'),
                count($dbHits)
            );
        }
        $vulns = get_option('ariasesu_vulnerable_plugins', []);
        if (is_array($vulns) && $vulns !== []) {
            $lines[] = sprintf(
                /* translators: %d: vulnerable plugin count */
                __('Vulnerable plugins flagged: %d', 'aria-security-suite'),
                count($vulns)
            );
        }
        $subject = sprintf(
            /* translators: %s: site name */
            __('[%s] Weekly security digest', 'aria-security-suite'),
            wp_specialchars_decode((string) get_option('blogname'), ENT_QUOTES)
        );
        if (wp_mail($to, $subject, implode("\n", $lines))) {
            update_option('ariasesu_last_digest', time(), false);
        }
    }
}

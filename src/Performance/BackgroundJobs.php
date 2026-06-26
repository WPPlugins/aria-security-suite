<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Performance;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Integrity\FileMonitor;
use AriaSecuritySuite\Integrity\HashScanner;

final class BackgroundJobs
{
    public static function register(): void
    {
        add_action('ariasesu_cron_integrity', [FileMonitor::class, 'snapshotAndCompare'], 5);
        add_action('ariasesu_cron_integrity', [HashScanner::class, 'runScheduledScan'], 10);
    }
}

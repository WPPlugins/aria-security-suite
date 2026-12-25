<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Api\Client;
use AriaSecuritySuite\Database\EventsRepository;
use AriaSecuritySuite\Settings\Options;

final class RemoteLogger
{
    private const QUEUE_OPTION = 'ariasesu_log_queue';

    public static function register(): void
    {
        add_action('ariasesu_cron_sync', [self::class, 'flushQueue'], 5);
    }

    /**
     * @param array<string, mixed>|null $context
     */
    public static function log(string $type, string $level, string $message, ?array $context = null): void
    {
        $ip = \AriaSecuritySuite\Ip\ClientIp::get();
        EventsRepository::insert($type, $level, $ip, $message, $context, false);
    }

    public static function flushQueue(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        // Drain any legacy option queue entries from older plugin versions once.
        $q = get_option(self::QUEUE_OPTION, []);
        if (is_array($q) && $q !== []) {
            $client = new Client();
            $batch = array_splice($q, 0, 50);
            $res = $client->postJson('/v1/log/ingest', ['events' => $batch]);
            if ($res['ok']) {
                if ($q === []) {
                    delete_option(self::QUEUE_OPTION);
                } else {
                    update_option(self::QUEUE_OPTION, $q, false);
                }
            }
        }

        self::syncTableEvents();
    }

    private static function syncTableEvents(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $rows = EventsRepository::getUnsynced(40);
        if ($rows === []) {
            return;
        }
        $events = [];
        $ids = [];
        foreach ($rows as $row) {
            $ids[] = (int) $row['id'];
            $ctx = null;
            if (! empty($row['context'])) {
                $decoded = json_decode((string) $row['context'], true);
                $ctx = is_array($decoded) ? $decoded : [];
            }
            $events[] = [
                'ts' => strtotime((string) $row['created_at']) ?: time(),
                'level' => (string) $row['level'],
                'type' => (string) $row['event_type'],
                'message' => (string) $row['message'],
                'context' => $ctx ?? new \stdClass(),
            ];
        }
        $client = new Client();
        $res = $client->postJson('/v1/log/ingest', ['events' => $events]);
        if ($res['ok']) {
            EventsRepository::markSynced($ids);
        }
    }
}

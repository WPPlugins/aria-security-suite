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
        self::enqueueLocal([
            'ts' => time(),
            'level' => $level,
            'type' => $type,
            'message' => $message,
            'context' => $context ?? new \stdClass(),
        ]);
    }

    /**
     * @param array<string, mixed> $event
     */
    private static function enqueueLocal(array $event): void
    {
        $q = get_option(self::QUEUE_OPTION, []);
        if (! is_array($q)) {
            $q = [];
        }
        $q[] = $event;
        if (count($q) > 200) {
            $q = array_slice($q, -200);
        }
        update_option(self::QUEUE_OPTION, $q, false);
    }

    public static function flushQueue(): void
    {
        if (! Options::isConfigured()) {
            return;
        }
        $q = get_option(self::QUEUE_OPTION, []);
        if (! is_array($q) || $q === []) {
            self::syncTableEvents();

            return;
        }

        $client = new Client();
        $batch = array_splice($q, 0, 50);
        update_option(self::QUEUE_OPTION, $q, false);

        $res = $client->postJson('/v1/log/ingest', ['events' => $batch]);
        if (! $res['ok']) {
            $merged = array_merge($batch, is_array($q) ? $q : []);
            update_option(self::QUEUE_OPTION, $merged, false);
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

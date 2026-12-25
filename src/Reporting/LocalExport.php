<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Reporting;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Admin\SecurityScore;
use AriaSecuritySuite\Database\EventsRepository;

/**
 * Local CSV / HTML exports (no cloud API required).
 */
final class LocalExport
{
    public static function eventsCsv(int $limit = 500): string
    {
        $rows = EventsRepository::recentExcluding($limit, 'traffic');
        $fh = fopen('php://temp', 'r+');
        if ($fh === false) {
            return '';
        }
        fputcsv($fh, ['id', 'created_at', 'type', 'level', 'ip', 'message', 'context'], ',', '"', '');
        foreach ($rows as $row) {
            fputcsv($fh, [
                self::csvCell($row['id'] ?? ''),
                self::csvCell($row['created_at'] ?? ''),
                self::csvCell($row['event_type'] ?? ''),
                self::csvCell($row['level'] ?? ''),
                self::csvCell($row['ip'] ?? ''),
                self::csvCell($row['message'] ?? ''),
                self::csvCell($row['context'] ?? ''),
            ], ',', '"', '');
        }
        rewind($fh);
        $csv = stream_get_contents($fh);
        fclose($fh);

        return is_string($csv) ? $csv : '';
    }

    /**
     * Neutralize spreadsheet formula injection characters in CSV exports.
     *
     * @param mixed $value
     */
    private static function csvCell($value): string
    {
        $str = (string) $value;
        if ($str !== '' && (preg_match('/^[\s\x00-\x1F]*[=+\-@|]/', $str) === 1 || in_array($str[0], ["\t", "\r", "\n"], true))) {
            return "'" . $str;
        }

        return $str;
    }

    public static function auditHtml(): string
    {
        $score = SecurityScore::calculate();
        $counts = EventsRepository::countsByTypeSince(time() - 30 * DAY_IN_SECONDS);
        $html = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Aria Security Report</title>';
        $html .= '<style>body{font-family:sans-serif;margin:2rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem;text-align:left}</style>';
        $html .= '</head><body>';
        $html .= '<h1>' . esc_html__('Aria Security Report', 'aria-security-suite') . '</h1>';
        $html .= '<p>' . esc_html(home_url()) . ' — ' . esc_html(gmdate('Y-m-d H:i:s')) . ' UTC</p>';
        $html .= '<p><strong>' . esc_html__('Score', 'aria-security-suite') . ':</strong> ';
        $html .= esc_html((string) $score['score']) . ' / 100 — ' . esc_html($score['grade']) . '</p>';
        if ($score['recommendations'] !== []) {
            $html .= '<h2>' . esc_html__('Recommendations', 'aria-security-suite') . '</h2><ul>';
            foreach ($score['recommendations'] as $rec) {
                $html .= '<li>' . esc_html($rec) . '</li>';
            }
            $html .= '</ul>';
        }
        $html .= '<h2>' . esc_html__('Events (30 days)', 'aria-security-suite') . '</h2><table><thead><tr><th>Type</th><th>Count</th></tr></thead><tbody>';
        foreach ($counts as $type => $total) {
            $html .= '<tr><td>' . esc_html($type) . '</td><td>' . esc_html((string) $total) . '</td></tr>';
        }
        $html .= '</tbody></table></body></html>';

        return $html;
    }
}

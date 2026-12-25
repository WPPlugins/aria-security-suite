<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Database\EventsRepository;

/**
 * Pure-PHP native SVG threat trend chart and top attackers table (zero external JS chart libraries).
 */
final class ThreatTrends
{
    public static function renderCard(int $days = 14): void
    {
        $series = EventsRepository::dailyTrends($days);
        $topIps = EventsRepository::topAttackers(7, 6);

        AdminUi::cardOpen(
            sprintf(
                /* translators: %d: number of days */
                __('Security Events Trend (%d days)', 'aria-security-suite'),
                $days
            ),
            'chart-bar'
        );

        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        echo self::renderSvg($series);

        echo '<h3>' . esc_html__('Top Source IPs (7 days)', 'aria-security-suite') . '</h3>';
        echo '<table class="widefat striped"><thead><tr><th>IP</th><th>' . esc_html__('Events', 'aria-security-suite') . '</th><th>' . esc_html__('Action', 'aria-security-suite') . '</th></tr></thead><tbody>';
        if ($topIps === []) {
            echo '<tr><td colspan="3">' . esc_html__('No security events recorded in the last 7 days.', 'aria-security-suite') . '</td></tr>';
        } else {
            foreach ($topIps as $row) {
                $ip = $row['ip'];
                echo '<tr><td><code>' . esc_html($ip) . '</code></td><td>' . esc_html((string) $row['hits']) . '</td><td>';
                echo '<button type="button" class="button-link ariasesu-permban-ip" data-ip="' . esc_attr($ip) . '">' . esc_html__('Ban IP', 'aria-security-suite') . '</button>';
                echo ' | <button type="button" class="button-link ariasesu-allow-ip" data-ip="' . esc_attr($ip) . '">' . esc_html__('Allowlist', 'aria-security-suite') . '</button>';
                echo '</td></tr>';
            }
        }
        echo '</tbody></table>';

        AdminUi::cardClose();
    }

    /**
     * Generates a clean inline SVG bar chart from daily counts.
     *
     * @param list<array{day: string, count: int}> $series
     */
    public static function renderSvg(array $series): string
    {
        if ($series === []) {
            return '<p class="description">' . esc_html__('No trend data available.', 'aria-security-suite') . '</p>';
        }
        $width = 560;
        $height = 150;
        $padX = 24;
        $padTop = 16;
        $padBottom = 26;
        $plotW = $width - $padX * 2;
        $plotH = $height - $padTop - $padBottom;

        $maxVal = 1;
        foreach ($series as $pt) {
            if ((int) $pt['count'] > $maxVal) {
                $maxVal = (int) $pt['count'];
            }
        }

        $n = count($series);
        $step = $plotW / max(1, $n);
        $barW = max(6, min(28, $step * 0.65));

        $svg = '<svg class="ariasesu-trend-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $width . ' ' . $height . '" role="img" aria-label="' . esc_attr__('Security events bar chart', 'aria-security-suite') . '">';
        // Horizontal guide lines.
        $svg .= '<line x1="' . $padX . '" y1="' . ($padTop + $plotH) . '" x2="' . ($width - $padX) . '" y2="' . ($padTop + $plotH) . '" stroke="#dcdcde" stroke-width="1"/>';
        $svg .= '<line x1="' . $padX . '" y1="' . $padTop . '" x2="' . ($width - $padX) . '" y2="' . $padTop . '" stroke="#f0f0f1" stroke-dasharray="3,3" stroke-width="1"/>';

        foreach ($series as $i => $pt) {
            $count = (int) $pt['count'];
            $day = (string) $pt['day'];
            $barH = $count > 0 ? max(3, (int) round(($count / $maxVal) * $plotH)) : 1;
            $x = round($padX + $i * $step + ($step - $barW) / 2, 1);
            $y = $padTop + $plotH - $barH;
            $fill = $count > 0 ? '#2271b1' : '#dcdcde';
            $label = substr($day, 5); // MM-DD
            $svg .= '<g><rect x="' . $x . '" y="' . $y . '" width="' . round($barW, 1) . '" height="' . $barH . '" rx="3" fill="' . $fill . '">';
            $svg .= '<title>' . esc_html($day . ': ' . $count) . '</title></rect>';
            if ($i === 0 || $i === $n - 1 || $i % max(1, (int) floor($n / 5)) === 0) {
                $tx = round($x + $barW / 2, 1);
                $svg .= '<text x="' . $tx . '" y="' . ($height - 8) . '" text-anchor="middle" font-size="9" fill="#646970">' . esc_html($label) . '</text>';
            }
            $svg .= '</g>';
        }
        $svg .= '<text x="' . $padX . '" y="11" font-size="9" fill="#646970">max: ' . esc_html((string) $maxVal) . '</text>';
        $svg .= '</svg>';

        return $svg;
    }
}

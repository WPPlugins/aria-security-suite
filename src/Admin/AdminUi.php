<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Shared layout helpers for WP Security admin screens.
 */
final class AdminUi
{
    public static function wrapOpen(string $title): void
    {
        echo '<div class="wrap ariasesu-wrap">';
        echo '<h1 class="ariasesu-title">' . esc_html($title) . '</h1>';
    }

    public static function wrapClose(): void
    {
        echo '</div>';
    }

    /**
     * @param array<string, string> $items slug => label
     */
    public static function subnav(string $current, array $items): void
    {
        echo '<nav class="ariasesu-subnav" aria-label="' . esc_attr__('WP Security sections', 'aria-security-suite') . '"><ul>';
        foreach ($items as $slug => $label) {
            $url = admin_url('admin.php?page=' . rawurlencode($slug));
            $class = $slug === $current ? ' is-active' : '';
            echo '<li><a class="ariasesu-subnav-link' . esc_attr($class) . '" href="' . esc_url($url) . '">' . esc_html($label) . '</a></li>';
        }
        echo '</ul></nav>';
    }

    public static function cardOpen(string $heading, ?string $iconDash = 'shield'): void
    {
        echo '<section class="ariasesu-card">';
        echo '<header class="ariasesu-card-head">';
        if ($iconDash !== null && $iconDash !== '') {
            echo '<span class="dashicons dashicons-' . esc_attr($iconDash) . '" aria-hidden="true"></span>';
        }
        echo '<h2>' . esc_html($heading) . '</h2></header><div class="ariasesu-card-body">';
    }

    public static function cardClose(): void
    {
        echo '</div></section>';
    }

    public static function badgeOk(string $text): string
    {
        return '<span class="ariasesu-badge ariasesu-badge--ok">' . esc_html($text) . '</span>';
    }

    public static function badgeWarn(string $text): string
    {
        return '<span class="ariasesu-badge ariasesu-badge--warn">' . esc_html($text) . '</span>';
    }

    public static function badgeNeutral(string $text): string
    {
        return '<span class="ariasesu-badge ariasesu-badge--neutral">' . esc_html($text) . '</span>';
    }
}

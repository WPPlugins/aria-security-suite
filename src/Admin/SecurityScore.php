<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

final class SecurityScore
{
    /**
     * @return array{score: int, max_score: int, grade: string, recommendations: array<string>}
     */
    public static function calculate(): array
    {
        $score = 0;
        $maxScore = 100;
        $recommendations = [];

        // 1. API Configuration (30 points)
        if (Options::isConfigured()) {
            $score += 30;
        } else {
            $recommendations[] = __('API connection is not established. Please connect the plugin to the server.', 'aria-security-suite');
        }

        // 2. Hide Login (15 points) - will be implemented in phase 2
        // For now, let's assume it's part of Options
        if ((bool) get_option('ariasesu_hide_login_enabled', false)) {
            $score += 15;
        } else {
            $recommendations[] = __('Hide login page is not enabled.', 'aria-security-suite');
        }

        // 3. XML-RPC Disabled (15 points)
        if (Options::xmlrpcDisabled()) {
            $score += 15;
        } else {
            $recommendations[] = __('XML-RPC is not disabled. It is recommended to disable it.', 'aria-security-suite');
        }

        // 4. Honeypot (10 points)
        if (Options::honeypotLoginEnabled() && Options::formHoneypotEnabled()) {
            $score += 10;
        } else {
            $recommendations[] = __('Honeypot is not enabled on forms.', 'aria-security-suite');
        }

        // 5. 2FA (10 points)
        if ((bool) get_option('ariasesu_2fa_enabled', false)) {
            $score += 10;
        } else {
            $recommendations[] = __('Two-Factor Authentication (2FA) is not enabled.', 'aria-security-suite');
        }

        // 6. Malware Scanner (10 points) - phase 4
        if ((bool) get_option('ariasesu_scanner_enabled', false)) {
            $score += 10;
        } else {
            $recommendations[] = __('Malware and file scanner is not enabled.', 'aria-security-suite');
        }

        // 7. Security Headers (10 points)
        if (Options::getXFrameOptions() !== '' && Options::nosniffHeaderEnabled()) {
            $score += 10;
        } else {
            $recommendations[] = __('Security headers are not configured properly.', 'aria-security-suite');
        }

        // Ensure score doesn't exceed max (can happen if max changes)
        $score = min($score, $maxScore);

        $grade = 'F';
        if ($score >= 90) {
            $grade = 'A';
        } elseif ($score >= 80) {
            $grade = 'B';
        } elseif ($score >= 70) {
            $grade = 'C';
        } elseif ($score >= 60) {
            $grade = 'D';
        }

        return [
            'score' => $score,
            'max_score' => $maxScore,
            'grade' => $grade,
            'recommendations' => $recommendations,
        ];
    }
}

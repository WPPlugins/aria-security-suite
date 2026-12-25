<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Firewall\UserAgentFilter;
use AriaSecuritySuite\Integrity\MalwareScanner;
use AriaSecuritySuite\Integrity\VulnerabilityScanner;
use AriaSecuritySuite\Performance\ActionSchedulerBridge;
use AriaSecuritySuite\Services\CentralReporting;
use AriaSecuritySuite\Services\QuotaService;
use AriaSecuritySuite\Settings\Options;
use AriaSecuritySuite\Util\RequestSanitizer;

final class AdminMenu
{
    public static function register(): void
    {
        add_menu_page(
            __('Aria', 'aria-security-suite'),
            __('Aria', 'aria-security-suite'),
            'manage_options',
            'aria-security-suite',
            [self::class, 'renderRouter'],
            'dashicons-shield',
            65
        );

        $nav = self::navItems();
        $icons = self::navIcons();
        $first = true;
        foreach ($nav as $slug => $label) {
            $menu_title = isset($icons[$slug])
                ? '<span class="dashicons ' . esc_attr($icons[$slug]) . ' ariasesu-submenu-icon"></span>' . $label
                : $label;

            if ($first) {
                $first = false;
                add_submenu_page(
                    'aria-security-suite',
                    $label,
                    $menu_title,
                    'manage_options',
                    $slug,
                    [self::class, 'renderRouter']
                );
                continue;
            }
            add_submenu_page(
                'aria-security-suite',
                $label,
                $menu_title,
                'manage_options',
                $slug,
                [self::class, 'renderRouter']
            );
        }

        add_action('admin_init', [self::class, 'handlePost']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueueAssets']);
    }

    /**
     * @return array<string, string>
     */
    private static function navItems(): array
    {
        return [
            'aria-security-suite' => __('Dashboard', 'aria-security-suite'),
            'aria-security-suite-traffic' => __('Live Traffic', 'aria-security-suite'),
            'aria-security-suite-connection' => __('API & Connection', 'aria-security-suite'),
            'aria-security-suite-waf' => __('WAF & Edge', 'aria-security-suite'),
            'aria-security-suite-ids' => __('Login & IDS', 'aria-security-suite'),
            'aria-security-suite-integrity' => __('File Integrity', 'aria-security-suite'),
            'aria-security-suite-logs' => __('Logs & Monitoring', 'aria-security-suite'),
            'aria-security-suite-notify' => __('Alerts & Notifications', 'aria-security-suite'),
            'aria-security-suite-hardening' => __('Hardening', 'aria-security-suite'),
            'aria-security-suite-sessions' => __('Sessions', 'aria-security-suite'),
            'aria-security-suite-tools' => __('Tools', 'aria-security-suite'),
            'aria-security-suite-performance' => __('Performance', 'aria-security-suite'),
            'aria-security-suite-docs' => __('Documentation', 'aria-security-suite'),
        ];
    }

    /**
     * @return array<string, string>
     */
    private static function navIcons(): array
    {
        return [
            'aria-security-suite' => 'dashicons-dashboard',
            'aria-security-suite-traffic' => 'dashicons-chart-area',
            'aria-security-suite-connection' => 'dashicons-admin-network',
            'aria-security-suite-waf' => 'dashicons-shield',
            'aria-security-suite-ids' => 'dashicons-lock',
            'aria-security-suite-integrity' => 'dashicons-media-code',
            'aria-security-suite-logs' => 'dashicons-list-view',
            'aria-security-suite-notify' => 'dashicons-megaphone',
            'aria-security-suite-hardening' => 'dashicons-admin-tools',
            'aria-security-suite-sessions' => 'dashicons-groups',
            'aria-security-suite-tools' => 'dashicons-admin-tools',
            'aria-security-suite-performance' => 'dashicons-performance',
            'aria-security-suite-docs' => 'dashicons-book-alt',
        ];
    }

    public static function enqueueAssets(string $hook): void
    {
        if (strpos($hook, 'aria-security-suite') === false) {
            return;
        }
        wp_enqueue_style(
            'aria-security-suite-admin',
            plugins_url('assets/admin.css', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION
        );
        wp_enqueue_script(
            'aria-security-suite-admin',
            plugins_url('assets/admin.js', ARIASECU_PLUGIN_FILE),
            ['jquery'],
            ARIASECU_VERSION,
            [
                'in_footer' => true,
            ]
        );
        wp_localize_script('aria-security-suite-admin', 'ariasesuRest', [
            'root' => esc_url_raw(rest_url('aria-security-suite/v1/')),
            'nonce' => wp_create_nonce('wp_rest'),
        ]);
    }

    public static function handlePost(): void
    {
        if (! isset($_POST['ariasesu_save']) || ! current_user_can('manage_options')) {
            return;
        }
        check_admin_referer('ariasesu_save_settings');
        $screen = isset($_POST['ariasesu_screen']) ? sanitize_key((string) wp_unslash($_POST['ariasesu_screen'])) : '';

        switch ($screen) {
            case 'traffic':
                self::saveTraffic();
                break;
            case 'connection':
                self::saveConnection();
                break;
            case 'waf':
                self::saveWaf();
                FeatureScreens::saveWaf();
                break;
            case 'ids':
                self::saveIds();
                FeatureScreens::saveIds();
                break;
            case 'integrity':
                self::saveIntegrity();
                FeatureScreens::saveIntegrity();
                break;
            case 'logs':
                self::saveLogs();
                FeatureScreens::saveLogs();
                break;
            case 'notify':
                self::saveNotify();
                FeatureScreens::saveNotify();
                break;
            case 'hardening':
                self::saveHardening();
                FeatureScreens::saveHardening();
                break;
            case 'performance':
                self::savePerformance();
                break;
            default:
                return;
        }

        delete_transient('ariasesu_score_cache');
        add_settings_error('ariasesu', 'saved', __('Settings saved.', 'aria-security-suite'), 'success');
    }

    private static function saveTraffic(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setLiveTrafficEnabled(! empty($_POST['ariasesu_live_traffic_enabled']));
    }

    private static function saveConnection(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $siteId = isset($_POST['ariasesu_site_id']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_site_id'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $apiKey = isset($_POST['ariasesu_api_key']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_api_key'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $siteSecret = isset($_POST['ariasesu_site_secret']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_site_secret'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $apiBase = isset($_POST['ariasesu_api_base']) ? esc_url_raw((string) wp_unslash($_POST['ariasesu_api_base'])) : '';

        $parts = [
            'site_id' => $siteId,
            'api_base' => $apiBase,
        ];
        if ($apiKey !== '') {
            $parts['api_key'] = $apiKey;
        }
        if ($siteSecret !== '') {
            $parts['site_secret'] = $siteSecret;
        }
        Options::saveCredentials($parts);
        VulnerabilityScanner::syncSchedule();
    }

    private static function saveWaf(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $fail = isset($_POST['ariasesu_fail_mode']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_fail_mode'])) : 'open';
        Options::setFailMode($fail === 'closed' ? 'closed' : 'open');

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $headersRaw = isset($_POST['ariasesu_trusted_headers']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_trusted_headers'])) : '';
        $lines = array_filter(array_map('trim', preg_split('/\r\n|\r|\n/', $headersRaw) ?: []));
        Options::setTrustedProxyHeaders(RequestSanitizer::proxyHeaderNames($lines));

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $ttl = isset($_POST['ariasesu_waf_ttl']) ? (int) $_POST['ariasesu_waf_ttl'] : 60;
        update_option('ariasesu_waf_cache_ttl', max(5, min(600, $ttl)), false);

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $uaOn = ! empty($_POST['ariasesu_ua_filter']);
        Options::setUserAgentFilterEnabled($uaOn);
        if ($uaOn && Options::isConfigured()) {
            UserAgentFilter::syncRules();
        }
    }

    private static function saveIds(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $intel = isset($_POST['ariasesu_login_intel_fail']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_login_intel_fail'])) : 'open';
        Options::setLoginIntelFailMode($intel === 'strict' ? 'strict' : 'open');
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setDeviceFingerprintEnabled(! empty($_POST['ariasesu_device_fingerprint']));
    }

    private static function saveIntegrity(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setSandboxConsent(! empty($_POST['ariasesu_sandbox_consent']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $scannerOn = ! empty($_POST['ariasesu_scanner_enabled']);
        Options::setScannerEnabled($scannerOn);
        MalwareScanner::syncSchedule();
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $vulnOn = ! empty($_POST['ariasesu_vuln_scanner_enabled']);
        Options::setVulnerabilityScannerEnabled($vulnOn);
        VulnerabilityScanner::syncSchedule();
    }

    private static function saveLogs(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setLogRetentionDays(isset($_POST['ariasesu_log_retention']) ? (int) $_POST['ariasesu_log_retention'] : Options::getLogRetentionDays());
    }

    private static function saveNotify(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $slack = isset($_POST['ariasesu_webhook_slack']) ? esc_url_raw((string) wp_unslash($_POST['ariasesu_webhook_slack'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $tg = isset($_POST['ariasesu_webhook_telegram']) ? esc_url_raw((string) wp_unslash($_POST['ariasesu_webhook_telegram'])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $genericWh = isset($_POST['ariasesu_webhook_generic']) ? esc_url_raw((string) wp_unslash($_POST['ariasesu_webhook_generic'])) : '';
        Options::setWebhookUrl('slack', $slack);
        Options::setWebhookUrl('telegram', $tg);
        Options::setGenericWebhookUrl($genericWh);
    }

    private static function saveHardening(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setHoneypotLoginEnabled(! empty($_POST['ariasesu_honeypot_login']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setFormHoneypotEnabled(! empty($_POST['ariasesu_form_honeypot']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setSqlMonitorExtendedEnabled(! empty($_POST['ariasesu_sql_monitor_extended']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setBehavioralAnalysisEnabled(! empty($_POST['ariasesu_behavioral']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setBehavioralAction(isset($_POST['ariasesu_behavioral_action']) ? sanitize_key((string) wp_unslash($_POST['ariasesu_behavioral_action'])) : 'log');
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setRapidNavThreshold(isset($_POST['ariasesu_rapid_nav']) ? (int) $_POST['ariasesu_rapid_nav'] : Options::getRapidNavThreshold());
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setBotTrapEnabled(! empty($_POST['ariasesu_bot_trap']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setBotTrapSlug(isset($_POST['ariasesu_bot_trap_slug']) ? sanitize_title((string) wp_unslash($_POST['ariasesu_bot_trap_slug'])) : Options::getBotTrapSlug());

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $xfo = isset($_POST['ariasesu_x_frame_options']) ? sanitize_text_field((string) wp_unslash($_POST['ariasesu_x_frame_options'])) : 'SAMEORIGIN';
        Options::setXFrameOptions($xfo);
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        Options::setNosniffHeaderEnabled(! empty($_POST['ariasesu_x_content_type_nosniff']));
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $csp = isset($_POST['ariasesu_csp_header']) ? sanitize_textarea_field((string) wp_unslash($_POST['ariasesu_csp_header'])) : '';
        $csp = trim((string) preg_replace('/[\r\n]+/', ' ', $csp));
        Options::setCspHeader($csp);
    }

    private static function savePerformance(): void
    {
        if (ActionSchedulerBridge::available()) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $useAs = ! empty($_POST['ariasesu_use_as']);
            Options::setUseActionScheduler($useAs);
            delete_transient('ariasesu_as_checked');
            if ($useAs) {
                ActionSchedulerBridge::ensureScheduled(true);
            } else {
                ActionSchedulerBridge::unscheduleAll(true);
            }
        }
    }

    public static function renderRouter(): void
    {
        if (! current_user_can('manage_options')) {
            return;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $page = isset($_GET['page']) ? sanitize_key((string) wp_unslash($_GET['page'])) : 'aria-security-suite';
        $nav = self::navItems();
        if (! isset($nav[$page])) {
            $page = 'aria-security-suite';
        }

        settings_errors('ariasesu');
        AdminUi::wrapOpen($nav[$page]);
        AdminUi::subnav($page, $nav);

        switch ($page) {
            case 'aria-security-suite':
                self::renderDashboard();
                break;
            case 'aria-security-suite-traffic':
                self::renderTraffic();
                break;
            case 'aria-security-suite-connection':
                self::renderConnection();
                break;
            case 'aria-security-suite-waf':
                self::renderWaf();
                break;
            case 'aria-security-suite-ids':
                self::renderIds();
                break;
            case 'aria-security-suite-integrity':
                self::renderIntegrity();
                break;
            case 'aria-security-suite-logs':
                self::renderLogs();
                break;
            case 'aria-security-suite-notify':
                self::renderNotify();
                break;
            case 'aria-security-suite-hardening':
                self::renderHardening();
                break;
            case 'aria-security-suite-sessions':
                FeatureScreens::renderSessions();
                break;
            case 'aria-security-suite-tools':
                FeatureScreens::renderTools();
                break;
            case 'aria-security-suite-performance':
                self::renderPerformance();
                break;
            case 'aria-security-suite-docs':
                self::renderDocs();
                break;
            default:
                self::renderDashboard();
        }

        AdminUi::wrapClose();
    }

    private static function formOpen(string $screen): void
    {
        echo '<form method="post" class="ariasesu-settings-form">';
        wp_nonce_field('ariasesu_save_settings');
        echo '<input type="hidden" name="ariasesu_screen" value="' . esc_attr($screen) . '" />';
    }

    private static function formSubmit(): void
    {
        echo '<p class="submit"><button type="submit" name="ariasesu_save" class="button button-primary button-hero">' . esc_html__('Save Changes', 'aria-security-suite') . '</button></p>';
        echo '</form>';
    }

    public static function renderDashboard(): void
    {
        $quota = QuotaService::getCached();
        $hb = (int) get_option('ariasesu_last_heartbeat', 0);
        $hbOk = get_option('ariasesu_last_heartbeat_ok', '');
        $configured = Options::isConfigured();
        $scoreData = SecurityScore::calculate();

        $lockdown = \AriaSecuritySuite\Firewall\LockdownMode::isActive();
        echo '<div class="ariasesu-hero' . ($lockdown ? ' ariasesu-hero--lockdown' : '') . '">';
        echo '<div><h2>' . esc_html__('Enterprise Security Center', 'aria-security-suite') . '</h2>';
        echo '<p>' . esc_html__('Secure API connection, Cloud WAF, IDS, File Integrity, and Threat Reporting.', 'aria-security-suite') . '</p></div>';
        echo '<div class="ariasesu-actions">';
        echo '<button type="button" class="button ' . ($lockdown ? 'ariasesu-btn-danger-active' : 'ariasesu-btn-danger') . '" id="ariasesu-lockdown-toggle" data-active="' . ($lockdown ? '1' : '0') . '">';
        echo $lockdown
            ? esc_html__('Disable Lockdown Mode', 'aria-security-suite')
            : esc_html__('Emergency Lockdown (Under Attack)', 'aria-security-suite');
        echo '</button>';
        echo '<a class="button button-primary" href="' . esc_url(admin_url('admin.php?page=aria-security-suite-connection')) . '">' . esc_html__('API Setup', 'aria-security-suite') . '</a>';
        echo '<button type="button" class="button" id="aria-security-suite-quota-refresh">' . esc_html__('Refresh Quota', 'aria-security-suite') . '</button>';
        echo '</div></div>';

        ThreatTrends::renderCard(14);

        echo '<div class="ariasesu-grid">';

        AdminUi::cardOpen(__('Security Score', 'aria-security-suite'), 'awards');
        echo '<div class="ariasesu-score-container">';
        echo '<div class="ariasesu-score-circle ariasesu-grade-' . esc_attr(strtolower($scoreData['grade'])) . '">';
        echo '<span>' . esc_html((string) $scoreData['score']) . '</span>';
        echo '</div>';
        echo '<div class="ariasesu-score-details">';
        // translators: %s is the security grade (e.g. A, B, C)
        echo '<h3>' . esc_html(sprintf(__('Grade %s', 'aria-security-suite'), $scoreData['grade'])) . '</h3>';
        if (! empty($scoreData['recommendations'])) {
            echo '<ul class="ariasesu-score-recs">';
            foreach (array_slice($scoreData['recommendations'], 0, 3) as $rec) {
                echo '<li>' . esc_html($rec) . '</li>';
            }
            echo '</ul>';
        } else {
            echo '<p class="description">' . esc_html__('Your website is at the highest security level.', 'aria-security-suite') . '</p>';
        }
        echo '</div></div>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Connection Status', 'aria-security-suite'), 'cloud');
        echo '<p><strong>' . esc_html__('Heartbeat', 'aria-security-suite') . ':</strong> ';
        echo $hb ? esc_html(gmdate('Y-m-d H:i:s', $hb) . ' UTC') : esc_html__('Never', 'aria-security-suite');
        echo ' — ';
        echo wp_kses_post($hbOk === '1' ? AdminUi::badgeOk('OK') : ($hbOk === '0' ? AdminUi::badgeWarn('FAIL') : AdminUi::badgeNeutral('—')));
        echo '</p>';
        echo '<p><strong>' . esc_html__('API Configuration', 'aria-security-suite') . ':</strong> ';
        echo wp_kses_post($configured ? AdminUi::badgeOk(__('Yes', 'aria-security-suite')) : AdminUi::badgeWarn(__('No — complete from the Connection menu', 'aria-security-suite')));
        echo '</p>';
        AdminUi::cardClose();

        AdminUi::cardOpen(__('API Quota', 'aria-security-suite'), 'chart-line');
        if (is_array($quota)) {
            echo '<p>' . esc_html(sprintf('Usage: %d / %d', (int) ($quota['usage'] ?? 0), (int) ($quota['limit'] ?? 0))) . '</p>';
            if (! empty($quota['reset_at'])) {
                echo '<p>' . esc_html(sprintf('Reset: %s UTC', gmdate('Y-m-d H:i:s', (int) $quota['reset_at']))) . '</p>';
            }
        } else {
            echo '<p>' . esc_html__('No cached data. Run Heartbeat.', 'aria-security-suite') . '</p>';
        }
        AdminUi::cardClose();

        AdminUi::cardOpen(__('Threat Map', 'aria-security-suite'), 'location-alt');
        echo '<div id="aria-security-suite-threat-map"><p>' . esc_html__('Loading…', 'aria-security-suite') . '</p></div>';
        AdminUi::cardClose();

        AdminUi::cardOpen(esc_html__('PDF Report', 'aria-security-suite'), 'media-document');
        echo '<p><button type="button" class="button button-primary" id="aria-security-suite-audit-pdf">' . esc_html__('Request PDF Link', 'aria-security-suite') . '</button></p>';
        echo '<div id="aria-security-suite-audit-result"></div>';
        AdminUi::cardClose();

        $report = CentralReporting::getCachedReport();
        $reportTs = CentralReporting::getCachedReportTime();
        AdminUi::cardOpen(esc_html__('Multisite Information (Cached)', 'aria-security-suite'), 'networking');
        if ($reportTs > 0) {
            echo '<p>' . esc_html(gmdate('Y-m-d H:i:s', $reportTs) . ' UTC') . '</p>';
        }
        if ($report !== null && $report !== []) {
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
            echo '<pre class="ariasesu-report-pre">' . esc_html(wp_json_encode($report, JSON_PRETTY_PRINT)) . '</pre>';
        } else {
            echo '<p>' . esc_html__('Empty', 'aria-security-suite') . '</p>';
        }
        AdminUi::cardClose();

        AdminUi::cardOpen(esc_html__('Central Actions', 'aria-security-suite'), 'update');
        echo '<p><button type="button" class="button" id="aria-security-suite-push-sync">' . esc_html__('Sync Settings to API', 'aria-security-suite') . '</button></p>';
        echo '<div id="aria-security-suite-push-sync-result"></div>';
        echo '<p><button type="button" class="button" id="aria-security-suite-backup-request">' . esc_html__('Encrypted Cloud Backup', 'aria-security-suite') . '</button> ';
        echo '<button type="button" class="button" id="aria-security-suite-backup-restore">' . esc_html__('Restore with Backup ID', 'aria-security-suite') . '</button></p>';
        echo '<div id="aria-security-suite-backup-result"></div>';
        AdminUi::cardClose();

        echo '</div>';
    }

    public static function renderTraffic(): void
    {
        $enabled = Options::liveTrafficEnabled();
        
        self::formOpen('traffic');
        AdminUi::cardOpen(esc_html__('Traffic Monitoring Settings', 'aria-security-suite'), 'chart-bar');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('Live Traffic Monitoring', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_live_traffic_enabled" value="1" ' . checked($enabled, true, false) . ' /> ';
        echo esc_html__('Enable real-time logging of all requests to the database', 'aria-security-suite') . '</label>';
        echo '</td></tr></table>';
        AdminUi::cardClose();
        self::formSubmit();

        if ($enabled) {
            AdminUi::cardOpen(esc_html__('Live Traffic Dashboard', 'aria-security-suite'), 'visibility');
            echo '<div class="ariasesu-traffic-dashboard">';
            echo '<div class="ariasesu-traffic-controls">';
            echo '<button type="button" class="button button-primary" id="ariasesu-traffic-refresh">' . esc_html__('Refresh Now', 'aria-security-suite') . '</button> ';
            echo '<label><input type="checkbox" id="ariasesu-traffic-auto" checked /> ' . esc_html__('Auto-refresh (5s)', 'aria-security-suite') . '</label>';
            echo '</div>';
            
            // Chart area
            echo '<div class="ariasesu-traffic-chart-wrap">';
            echo '<div class="ariasesu-chart-box">';
            echo '<h4>' . esc_html__('Response Codes (Recent)', 'aria-security-suite') . '</h4>';
            echo '<div class="ariasesu-traffic-stats">';
            echo '<div class="stat-box"><strong class="ariasesu-stat--2xx" id="ts-2xx">0</strong>2xx</div>';
            echo '<div class="stat-box"><strong class="ariasesu-stat--3xx" id="ts-3xx">0</strong>3xx</div>';
            echo '<div class="stat-box"><strong class="ariasesu-stat--4xx" id="ts-4xx">0</strong>4xx</div>';
            echo '<div class="stat-box"><strong class="ariasesu-stat--5xx" id="ts-5xx">0</strong>5xx</div>';
            echo '</div></div></div>';

            echo '<div class="ariasesu-traffic-table-wrap">';
            echo '<table class="wp-list-table widefat fixed striped ariasesu-traffic-table" id="ariasesu-traffic-table">';
            echo '<thead><tr>';
            echo '<th class="col-time">' . esc_html__('Time', 'aria-security-suite') . '</th>';
            echo '<th class="col-ip">' . esc_html__('IP Address', 'aria-security-suite') . '</th>';
            echo '<th>' . esc_html__('Request', 'aria-security-suite') . '</th>';
            echo '<th class="col-status">' . esc_html__('Status', 'aria-security-suite') . '</th>';
            echo '</tr></thead>';
            echo '<tbody><tr><td colspan="4">' . esc_html__('Loading...', 'aria-security-suite') . '</td></tr></tbody>';
            echo '</table>';
            echo '</div>';
            echo '</div>'; // wrap
            AdminUi::cardClose();
        }
    }

    public static function renderConnection(): void
    {
        $c = Options::getCredentials();
        self::formOpen('connection');
        AdminUi::cardOpen(__('Credentials & API Address', 'aria-security-suite'), 'admin-network');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row"><label for="ariasesu_api_base">' . esc_html__('API Base URL', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_api_base" id="ariasesu_api_base" type="url" class="large-text" value="' . esc_attr($c['api_base']) . '" placeholder="' . esc_attr(Options::DEFAULT_API_BASE) . '" /></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_site_id">' . esc_html__('Site ID', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_site_id" id="ariasesu_site_id" type="text" class="regular-text" value="' . esc_attr($c['site_id']) . '" autocomplete="off" /></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_api_key">' . esc_html__('API Key', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_api_key" id="ariasesu_api_key" type="password" class="regular-text" value="" placeholder="' . esc_attr__('Empty = Unchanged', 'aria-security-suite') . '" autocomplete="new-password" /></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_site_secret">' . esc_html__('Signature Secret', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_site_secret" id="ariasesu_site_secret" type="password" class="regular-text" value="" placeholder="' . esc_attr__('Empty = Unchanged', 'aria-security-suite') . '" autocomplete="new-password" /></td></tr>';
        echo '</table>';
        echo '<p class="ariasesu-actions"><button type="button" class="button" id="aria-security-suite-connection-test">' . esc_html__('Connection Test (Health)', 'aria-security-suite') . '</button> <span id="aria-security-suite-connection-test-result"></span></p>';
        AdminUi::cardClose();
        self::formSubmit();
    }

    public static function renderWaf(): void
    {
        $fail = Options::getFailMode();
        $headers = Options::getTrustedProxyHeaders();
        self::formOpen('waf');
        AdminUi::cardOpen(__('Cloud Firewall & CDN', 'aria-security-suite'), 'shield');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('Mode on API Error', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="radio" name="ariasesu_fail_mode" value="open" ' . checked($fail, 'open', false) . ' /> ' . esc_html__('Fail-open — Allow traffic', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_fail_mode" value="closed" ' . checked($fail, 'closed', false) . ' /> ' . esc_html__('Fail-closed — Block on WAF check error', 'aria-security-suite') . '</label>';
        echo '</td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_trusted_headers">' . esc_html__('Trusted Proxy Headers (One per line)', 'aria-security-suite') . '</label></th>';
        echo '<td><textarea name="ariasesu_trusted_headers" id="ariasesu_trusted_headers" rows="5" class="large-text code">' . esc_textarea(implode("\n", $headers)) . '</textarea>';
        echo '<p class="description">' . esc_html__('For Cloudflare, HTTP_CF_CONNECTING_IP is usually sufficient.', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_waf_ttl">' . esc_html__('WAF Decision Cache TTL (seconds)', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_waf_ttl" id="ariasesu_waf_ttl" type="number" min="5" max="600" value="' . esc_attr((string) Options::getWafCacheTtl()) . '" /></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('User-Agent Filter from API', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_ua_filter" value="1" ' . checked(Options::userAgentFilterEnabled(), true, false) . ' /> ';
        echo esc_html__('Sync malicious UA list and block locally (lightweight)', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        AdminUi::cardClose();
        FeatureScreens::renderWafExtras();
        self::formSubmit();
    }

    public static function renderIds(): void
    {
        $intel = Options::getLoginIntelFailMode();
        self::formOpen('ids');
        AdminUi::cardOpen(__('Login, Global Bans & Limits', 'aria-security-suite'), 'lock');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('IP Intel on API Error', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="radio" name="ariasesu_login_intel_fail" value="open" ' . checked($intel, 'open', false) . ' /> ';
        echo esc_html__('Open — Assume low risk', 'aria-security-suite') . '</label><br />';
        echo '<label><input type="radio" name="ariasesu_login_intel_fail" value="strict" ' . checked($intel, 'strict', false) . ' /> ';
        echo esc_html__('Strict — Assume high risk (stricter login limits)', 'aria-security-suite') . '</label>';
        echo '<p class="description">' . esc_html__('Enterprise recommendation: You can be strict for logins when the API is disconnected.', 'aria-security-suite') . '</p></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Admin Device Fingerprint', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_device_fingerprint" value="1" ' . checked(Options::deviceFingerprintEnabled(), true, false) . ' /> ';
        echo esc_html__('Logout administrators on UA/Language change', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        AdminUi::cardClose();
        FeatureScreens::renderIdsExtras();
        self::formSubmit();
    }

    public static function renderIntegrity(): void
    {
        self::formOpen('integrity');
        AdminUi::cardOpen(__('Hash Scanner & Sandbox', 'aria-security-suite'), 'media-code');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('Sandbox Consent', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_sandbox_consent" value="1" ' . checked(Options::sandboxAllowed(), true, false) . ' /> ';
        echo esc_html__('If core files change, send up to 2MB sample to API (if upload_url is returned)', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Malware Scanner', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_scanner_enabled" value="1" ' . checked(Options::scannerEnabled(), true, false) . ' /> ';
        echo esc_html__('Run daily heuristic malware scan locally (no data sent externally)', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Vulnerability Scanner (Cloud API)', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_vuln_scanner_enabled" value="1" ' . checked(Options::vulnerabilityScannerEnabled(), true, false) . ' /> ';
        echo esc_html__('Send installed plugin slugs and versions to your configured Enterprise API for vulnerability checks (opt-in, off by default)', 'aria-security-suite') . '</label></td></tr>';
        echo '</table>';
        echo '<p class="description">' . esc_html__('Daily Cron: core file monitor, official checksums, and heuristic malware scan.', 'aria-security-suite') . '</p>';
        AdminUi::cardClose();
        FeatureScreens::renderIntegrityExtras();
        self::formSubmit();
    }

    public static function renderLogs(): void
    {
        self::formOpen('logs');
        AdminUi::cardOpen(__('Local Logs & SQL Analysis', 'aria-security-suite'), 'list-view');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row"><label for="ariasesu_log_retention">' . esc_html__('Event Retention (Days)', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_log_retention" id="ariasesu_log_retention" type="number" min="7" max="3650" value="' . esc_attr((string) Options::getLogRetentionDays()) . '" /></td></tr>';
        FeatureScreens::renderLogsExtras();
        echo '</table>';
        echo '<p class="description">' . esc_html__('Advanced SQL pattern analysis: Hardening menu or ARIASECU_QUERY_ANALYSIS constant in wp-config.php', 'aria-security-suite') . '</p>';
        AdminUi::cardClose();
        self::formSubmit();

        AdminUi::cardOpen(__('Security Events & Audit Log Explorer', 'aria-security-suite'), 'search');
        echo '<div class="ariasesu-events-toolbar">';
        echo '<select id="ariasesu-ev-type"><option value="">' . esc_html__('All security events (excl. traffic)', 'aria-security-suite') . '</option></select> ';
        echo '<select id="ariasesu-ev-level"><option value="">' . esc_html__('All levels', 'aria-security-suite') . '</option><option value="critical">critical</option><option value="warning">warning</option><option value="notice">notice</option><option value="info">info</option></select> ';
        echo '<input type="text" id="ariasesu-ev-ip" placeholder="' . esc_attr__('Filter by IP…', 'aria-security-suite') . '" /> ';
        echo '<input type="text" id="ariasesu-ev-q" placeholder="' . esc_attr__('Search message/context…', 'aria-security-suite') . '" /> ';
        echo '<button type="button" class="button button-primary" id="ariasesu-ev-search">' . esc_html__('Search', 'aria-security-suite') . '</button>';
        echo '</div>';
        echo '<table class="widefat striped" id="ariasesu-events-table" style="margin-top:10px;"><thead><tr>';
        echo '<th>' . esc_html__('Time (UTC)', 'aria-security-suite') . '</th><th>' . esc_html__('Type', 'aria-security-suite') . '</th><th>' . esc_html__('Level', 'aria-security-suite') . '</th><th>IP</th><th>' . esc_html__('Details', 'aria-security-suite') . '</th><th>' . esc_html__('Actions', 'aria-security-suite') . '</th>';
        echo '</tr></thead><tbody><tr><td colspan="6">' . esc_html__('Loading events…', 'aria-security-suite') . '</td></tr></tbody></table>';
        echo '<p class="ariasesu-actions"><button type="button" class="button" id="ariasesu-ev-prev" disabled>&laquo; ' . esc_html__('Previous', 'aria-security-suite') . '</button> ';
        echo '<span id="ariasesu-ev-pager"></span> ';
        echo '<button type="button" class="button" id="ariasesu-ev-next" disabled>' . esc_html__('Next', 'aria-security-suite') . ' &raquo;</button></p>';
        AdminUi::cardClose();
    }

    public static function renderNotify(): void
    {
        self::formOpen('notify');
        AdminUi::cardOpen(__('Slack, Telegram & Generic Webhook', 'aria-security-suite'), 'megaphone');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row"><label for="ariasesu_webhook_slack">Slack</label></th>';
        echo '<td><input name="ariasesu_webhook_slack" id="ariasesu_webhook_slack" type="url" class="large-text" value="' . esc_attr(Options::getWebhookUrl('slack')) . '" /></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_webhook_telegram">Telegram</label></th>';
        echo '<td><input name="ariasesu_webhook_telegram" id="ariasesu_webhook_telegram" type="url" class="large-text" value="' . esc_attr(Options::getWebhookUrl('telegram')) . '" /></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_webhook_generic">' . esc_html__('Generic JSON Webhook', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_webhook_generic" id="ariasesu_webhook_generic" type="url" class="large-text" value="' . esc_attr(Options::getGenericWebhookUrl()) . '" /></td></tr>';
        FeatureScreens::renderNotifyExtras();
        echo '</table>';
        AdminUi::cardClose();
        self::formSubmit();
    }

    public static function renderHardening(): void
    {
        self::formOpen('hardening');
        AdminUi::cardOpen(__('Honeypot, Behavior & Security Headers', 'aria-security-suite'), 'admin-tools');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('Login Honeypot', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_honeypot_login" value="1" ' . checked(Options::honeypotLoginEnabled(), true, false) . ' /> ';
        echo esc_html__('Trap for wp-login without token', 'aria-security-suite') . '</label>';
        if (Options::honeypotLoginEnabled()) {
            $tokenUrl = add_query_arg('wsec_token', Options::getLoginSecret(), site_url('wp-login.php', 'login'));
            echo '<p class="description">' . esc_html__('Bookmark your private login URL:', 'aria-security-suite') . ' <code>' . esc_html($tokenUrl) . '</code></p>';
        }
        echo '</td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Form Honeypot', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_form_honeypot" value="1" ' . checked(Options::formHoneypotEnabled(), true, false) . ' /> ';
        echo esc_html__('Comments and Registration', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Extended SQL', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_sql_monitor_extended" value="1" ' . checked(Options::sqlMonitorExtendedEnabled(), true, false) . ' /> ';
        echo esc_html__('SLEEP, DROP, BENCHMARK patterns', 'aria-security-suite') . '</label></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Behavioral Analysis', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_behavioral" value="1" ' . checked(Options::behavioralAnalysisEnabled(), true, false) . ' /> ';
        echo esc_html__('Rapid navigation and alerts', 'aria-security-suite') . '</label><br />';
        $bAct = Options::getBehavioralAction();
        echo '<label>' . esc_html__('Action on burst:', 'aria-security-suite') . ' <select name="ariasesu_behavioral_action">';
        echo '<option value="log" ' . selected($bAct, 'log', false) . '>' . esc_html__('Log & Alert only', 'aria-security-suite') . '</option>';
        echo '<option value="challenge" ' . selected($bAct, 'challenge', false) . '>' . esc_html__('Proof-of-Work Challenge', 'aria-security-suite') . '</option>';
        echo '<option value="temp_ban" ' . selected($bAct, 'temp_ban', false) . '>' . esc_html__('30-min Temporary Ban', 'aria-security-suite') . '</option>';
        echo '</select></label></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_rapid_nav">' . esc_html__('Rapid Navigation Threshold', 'aria-security-suite') . '</label></th>';
        echo '<td><input name="ariasesu_rapid_nav" id="ariasesu_rapid_nav" type="number" min="10" max="300" value="' . esc_attr((string) Options::getRapidNavThreshold()) . '" /></td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Bad Bot Trap (robots.txt)', 'aria-security-suite') . '</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_bot_trap" value="1" ' . checked(Options::botTrapEnabled(), true, false) . ' /> ';
        echo esc_html__('Ban scrapers that ignore robots.txt Disallow and visit the hidden trap path', 'aria-security-suite') . '</label><br />';
        echo '<input type="text" name="ariasesu_bot_trap_slug" class="regular-text" value="' . esc_attr(Options::getBotTrapSlug()) . '" /> ';
        echo '<span class="description">/' . esc_html(Options::getBotTrapSlug()) . '/</span></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_x_frame_options">X-Frame-Options</label></th>';
        echo '<td><input name="ariasesu_x_frame_options" id="ariasesu_x_frame_options" type="text" class="regular-text" value="' . esc_attr(Options::getXFrameOptions()) . '" /></td></tr>';
        echo '<tr><th scope="row">X-Content-Type-Options</th><td>';
        echo '<label><input type="checkbox" name="ariasesu_x_content_type_nosniff" value="1" ' . checked(Options::nosniffHeaderEnabled(), true, false) . ' /> nosniff</label></td></tr>';
        echo '<tr><th scope="row"><label for="ariasesu_csp_header">CSP</label></th>';
        echo '<td><textarea name="ariasesu_csp_header" id="ariasesu_csp_header" rows="4" class="large-text code">' . esc_textarea(Options::getCspHeader()) . '</textarea></td></tr>';
        echo '</table>';
        AdminUi::cardClose();
        FeatureScreens::renderHardeningExtras();
        self::formSubmit();
    }

    public static function renderPerformance(): void
    {
        $as = ActionSchedulerBridge::available();
        self::formOpen('performance');
        AdminUi::cardOpen(__('Cron & Action Scheduler', 'aria-security-suite'), 'performance');
        echo '<table class="form-table" role="presentation">';
        echo '<tr><th scope="row">' . esc_html__('Action Scheduler', 'aria-security-suite') . '</th><td>';
        if ($as) {
            echo '<label><input type="checkbox" name="ariasesu_use_as" value="1" ' . checked(Options::useActionScheduler(), true, false) . ' /> ';
            echo esc_html__('Use for heartbeat/sync if installed (e.g., with WooCommerce)', 'aria-security-suite') . '</label>';
        } else {
            echo '<p class="description">' . esc_html__('Action Scheduler not found — only WP-Cron is active. Recommendation: composer require woocommerce/action-scheduler', 'aria-security-suite') . '</p>';
        }
        echo '</td></tr>';
        echo '<tr><th scope="row">' . esc_html__('Scheduled Events', 'aria-security-suite') . '</th><td><ul class="ariasesu-cron-list">';
        foreach (['ariasesu_cron_heartbeat', 'ariasesu_cron_sync', 'ariasesu_cron_integrity', 'ariasesu_cron_log_rotate'] as $h) {
            $next = false;
            $runner = 'WP-Cron';
            if ($as && Options::useActionScheduler() && function_exists('as_next_scheduled_action') && in_array($h, ['ariasesu_cron_heartbeat', 'ariasesu_cron_sync'], true)) {
                $asNext = as_next_scheduled_action($h, [], 'aria-security-suite');
                if (is_int($asNext) && $asNext > 0) {
                    $next = $asNext;
                    $runner = 'Action Scheduler';
                }
            }
            if (! $next) {
                $next = wp_next_scheduled($h);
            }
            echo '<li><code>' . esc_html($h) . '</code> — ';
            echo $next ? esc_html(wp_date('Y-m-d H:i:s', (int) $next) . ' (' . $runner . ')') : esc_html__('Not scheduled', 'aria-security-suite');
            echo '</li>';
        }
        echo '</ul></td></tr>';
        echo '</table>';
        AdminUi::cardClose();
        self::formSubmit();
    }

    public static function renderDocs(): void
    {
        AdminUi::cardOpen(__('Quick Guide', 'aria-security-suite'), 'book-alt');
        echo '<ol class="ariasesu-docs-list">';
        echo '<li>' . esc_html__('First, fill out "API & Connection" with your staging/production URL and keys.', 'aria-security-suite') . '</li>';
        echo '<li>' . esc_html__('Set trusted headers in "WAF & Edge" to get real IPs behind CDNs.', 'aria-security-suite') . '</li>';
        echo '<li>' . esc_html__('HMAC signature and full contract details are in openapi/openapi.yaml and README.md.', 'aria-security-suite') . '</li>';
        echo '<li>' . esc_html__('For early loading, copy the MU-Plugin from the extras folder to wp-content/mu-plugins.', 'aria-security-suite') . '</li>';
        echo '<li>' . esc_html__('Enable TOTP 2FA from your WordPress profile. API email 2FA remains optional.', 'aria-security-suite') . '</li>';
        echo '<li>' . esc_html__('Use Tools for CSV/HTML exports and local encrypted backups. WP-CLI: wp aria score', 'aria-security-suite') . '</li>';
        echo '</ol>';
        if (file_exists(ARIASECU_PLUGIN_DIR . 'README.md')) {
            echo '<p><a class="button" href="' . esc_url(plugins_url('README.md', ARIASECU_PLUGIN_FILE)) . '" target="_blank" rel="noopener noreferrer">README.md</a></p>';
        }
        AdminUi::cardClose();
    }
}

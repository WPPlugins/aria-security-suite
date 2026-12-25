<?php

declare(strict_types=1);

namespace AriaSecuritySuite;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Admin\Abilities;
use AriaSecuritySuite\Admin\AdminMenu;
use AriaSecuritySuite\Admin\ProfileFields;
use AriaSecuritySuite\Admin\RestApi;
use AriaSecuritySuite\Admin\OnboardingWizard;
use AriaSecuritySuite\Admin\AdminBar;
use AriaSecuritySuite\Admin\DashboardWidget;
use AriaSecuritySuite\Auth\DeviceFingerprint;
use AriaSecuritySuite\Auth\TwoFactor;
use AriaSecuritySuite\Auth\HideLogin;
use AriaSecuritySuite\Auth\PasswordlessLogin;
use AriaSecuritySuite\Auth\SessionManager;
use AriaSecuritySuite\Auth\SessionPolicy;
use AriaSecuritySuite\Auth\LoginAlerts;
use AriaSecuritySuite\Auth\PasswordPolicy;
use AriaSecuritySuite\Auth\TempAccess;
use AriaSecuritySuite\Auth\WebAuthn;
use AriaSecuritySuite\Behavior\BehavioralAnalysis;
use AriaSecuritySuite\Cli\Commands;
use AriaSecuritySuite\Commerce\WooProtection;
use AriaSecuritySuite\Database\Schema;
use AriaSecuritySuite\Database\TablePrefixAdvisor;
use AriaSecuritySuite\Firewall\LockdownMode;
use AriaSecuritySuite\Firewall\NotFoundMonitor;
use AriaSecuritySuite\Firewall\TrustedProxySync;
use AriaSecuritySuite\Firewall\UploadScanner;
use AriaSecuritySuite\Firewall\UserAgentFilter;
use AriaSecuritySuite\Firewall\WafService;
use AriaSecuritySuite\Firewall\PhpExecutionBlocker;
use AriaSecuritySuite\Firewall\GeoBlocking;
use AriaSecuritySuite\Firewall\CloudflareIntegration;
use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Firewall\VirtualPatch;
use AriaSecuritySuite\Hardening\HardeningService;
use AriaSecuritySuite\Headers\CspReports;
use AriaSecuritySuite\Headers\SecurityHeaders;
use AriaSecuritySuite\Honeypot\BotTrap;
use AriaSecuritySuite\Honeypot\HoneypotService;
use AriaSecuritySuite\Honeypot\FormProtection;
use AriaSecuritySuite\Honeypot\ThirdPartyForms;
use AriaSecuritySuite\Integrity\ChecksumVerifier;
use AriaSecuritySuite\Integrity\MalwareScanner;
use AriaSecuritySuite\Integrity\PersistenceAuditor;
use AriaSecuritySuite\Integrity\PluginHealthScanner;
use AriaSecuritySuite\Integrity\VulnerabilityScanner;
use AriaSecuritySuite\Ids\BruteForceProtection;
use AriaSecuritySuite\Ids\EndpointRateLimit;
use AriaSecuritySuite\Ids\GlobalBanSync;
use AriaSecuritySuite\Ids\XmlrpcControl;
use AriaSecuritySuite\Logging\AuditLog;
use AriaSecuritySuite\Logging\CriticalChangeGuard;
use AriaSecuritySuite\Logging\LogRotation;
use AriaSecuritySuite\Logging\QueryAnalyzer;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Logging\TrafficMonitor;
use AriaSecuritySuite\Multisite\NetworkAdmin;
use AriaSecuritySuite\Performance\ActionSchedulerBridge;
use AriaSecuritySuite\Performance\BackgroundJobs;
use AriaSecuritySuite\Reporting\EmailDigest;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Services\CentralReporting;
use AriaSecuritySuite\Services\HeartbeatService;
use AriaSecuritySuite\Services\QuotaService;
use AriaSecuritySuite\Install\LegacyMigration;
use AriaSecuritySuite\Settings\Options;

final class Plugin
{
    private static ?self $instance = null;

    public static function instance(): self
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    public function boot(): void
    {
        LegacyMigration::maybeMigrate();
        Schema::maybeUpgrade();
        HardeningService::bootEarly();

        add_action('init', [$this, 'onInit'], 5);
        add_action('admin_menu', [AdminMenu::class, 'register']);
        add_action('rest_api_init', [RestApi::class, 'register']);
        ProfileFields::register();
        OnboardingWizard::register();
        AdminBar::register();
        DashboardWidget::register();
        Abilities::register();
        NetworkAdmin::register();
        Commands::register();

        HeartbeatService::register();
        QuotaService::register();
        BackgroundJobs::register();
        ActionSchedulerBridge::register();
        RemoteLogger::register();
        AuditLog::register();
        CriticalChangeGuard::register();
        EmailDigest::register();
        IpAccessList::register();
        LockdownMode::register();
        WafService::register();
        NotFoundMonitor::register();
        UploadScanner::register();
        TrustedProxySync::register();
        VirtualPatch::register();
        PhpExecutionBlocker::register();
        GeoBlocking::register();
        CloudflareIntegration::register();
        UserAgentFilter::register();
        BruteForceProtection::register();
        EndpointRateLimit::register();
        XmlrpcControl::register();
        GlobalBanSync::register();
        TwoFactor::register();
        HideLogin::register();
        PasswordlessLogin::register();
        WebAuthn::register();
        TempAccess::register();
        SessionManager::register();
        SessionPolicy::register();
        DeviceFingerprint::register();
        LoginAlerts::register();
        PasswordPolicy::register();
        QueryAnalyzer::register();
        WebhookNotifier::register();
        HoneypotService::register();
        BotTrap::register();
        FormProtection::register();
        ThirdPartyForms::register();
        WooProtection::register();
        TablePrefixAdvisor::register();
        HardeningService::register();
        SecurityHeaders::register();
        CspReports::register();
        MalwareScanner::register();
        ChecksumVerifier::register();
        PersistenceAuditor::register();
        PluginHealthScanner::register();
        VulnerabilityScanner::register();
        BehavioralAnalysis::register();
        TrafficMonitor::register();
        LogRotation::register();
        CentralReporting::register();
    }

    public function onInit(): void
    {
        load_plugin_textdomain('aria-security-suite', false, dirname(plugin_basename(ARIASECU_PLUGIN_FILE)) . '/languages');
        add_action('wp_enqueue_scripts', [self::class, 'enqueuePublicAssets']);
        add_action('login_enqueue_scripts', [self::class, 'enqueuePublicAssets']);
    }

    public static function enqueuePublicAssets(): void
    {
        if (! Options::formHoneypotEnabled() && ! Options::magicLinkEnabled()) {
            return;
        }
        wp_enqueue_style(
            'aria-security-suite-frontend',
            plugins_url('assets/frontend.css', ARIASECU_PLUGIN_FILE),
            [],
            ARIASECU_VERSION
        );
    }

    public static function activate(): void
    {
        Schema::createTables();
        Options::getLoginSecret();
        self::ensureCrons();
    }

    public static function ensureCrons(): void
    {
        $useAs = ActionSchedulerBridge::available() && Options::useActionScheduler();
        if ($useAs) {
            ActionSchedulerBridge::ensureScheduled(true);
        } else {
            if (! wp_next_scheduled('ariasesu_cron_heartbeat')) {
                wp_schedule_event(time() + 60, 'ariasesu_15min', 'ariasesu_cron_heartbeat');
            }
            if (! wp_next_scheduled('ariasesu_cron_sync')) {
                wp_schedule_event(time() + 120, 'ariasesu_15min', 'ariasesu_cron_sync');
            }
        }
        if (! wp_next_scheduled('ariasesu_cron_integrity')) {
            wp_schedule_event(time() + 300, 'daily', 'ariasesu_cron_integrity');
        }
        if (! wp_next_scheduled('ariasesu_cron_log_rotate')) {
            wp_schedule_event(time() + 900, 'daily', 'ariasesu_cron_log_rotate');
        }
        EmailDigest::syncSchedule();
        MalwareScanner::syncSchedule();
        VulnerabilityScanner::syncSchedule();
    }

    public static function deactivate(): void
    {
        ActionSchedulerBridge::unscheduleAll();
        wp_clear_scheduled_hook('ariasesu_cron_heartbeat');
        wp_clear_scheduled_hook('ariasesu_cron_sync');
        wp_clear_scheduled_hook('ariasesu_cron_integrity');
        wp_clear_scheduled_hook('ariasesu_cron_log_rotate');
        wp_clear_scheduled_hook('ariasesu_cron_vuln_scan');
        wp_clear_scheduled_hook('ariasesu_cron_malware_scan');
        wp_clear_scheduled_hook('ariasesu_cron_email_digest');
    }
}

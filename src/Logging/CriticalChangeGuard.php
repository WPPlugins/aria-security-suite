<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Logging;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Reporting\WebhookNotifier;
use AriaSecuritySuite\Settings\Options;

/**
 * Watches critical WordPress configuration and privilege changes
 * (admin_email, users_can_register, default_role, new administrator creation).
 */
final class CriticalChangeGuard
{
    public static function register(): void
    {
        add_action('update_option_admin_email', [self::class, 'onAdminEmailChanged'], 10, 2);
        add_action('update_option_users_can_register', [self::class, 'onRegistrationChanged'], 10, 2);
        add_action('update_option_default_role', [self::class, 'onDefaultRoleChanged'], 10, 2);
        add_action('user_register', [self::class, 'onUserRegister'], 20, 1);
    }

    /**
     * @param mixed $old
     * @param mixed $new
     */
    public static function onAdminEmailChanged($old, $new): void
    {
        $oldStr = (string) $old;
        $newStr = (string) $new;
        if ($oldStr === $newStr) {
            return;
        }
        $ctx = [
            'old_email' => $oldStr,
            'new_email' => $newStr,
            'actor_id' => get_current_user_id(),
            'ip' => ClientIp::get(),
        ];
        RemoteLogger::log('critical_admin_email', 'critical', 'Site admin_email option changed', $ctx);
        WebhookNotifier::maybeAlert('high', 'Critical: Site admin_email changed', $ctx);
        self::notifyPreviousAdmin($oldStr, __('Site admin email was changed', 'aria-security-suite'), sprintf("Old: %s\nNew: %s\nIP: %s", $oldStr, $newStr, $ctx['ip']));
    }

    /**
     * @param mixed $old
     * @param mixed $new
     */
    public static function onRegistrationChanged($old, $new): void
    {
        if (! (bool) $old && (bool) $new) {
            $ctx = [
                'actor_id' => get_current_user_id(),
                'ip' => ClientIp::get(),
            ];
            RemoteLogger::log('critical_registration_open', 'warning', 'Anyone-can-register setting was enabled', $ctx);
            WebhookNotifier::maybeAlert('high', 'Public user registration enabled', $ctx);
        }
    }

    /**
     * @param mixed $old
     * @param mixed $new
     */
    public static function onDefaultRoleChanged($old, $new): void
    {
        $newRole = (string) $new;
        if (in_array($newRole, ['administrator', 'editor'], true) && (string) $old !== $newRole) {
            $ctx = [
                'old_role' => (string) $old,
                'new_role' => $newRole,
                'actor_id' => get_current_user_id(),
                'ip' => ClientIp::get(),
            ];
            RemoteLogger::log('critical_default_role', 'critical', 'Default new-user role elevated', $ctx);
            WebhookNotifier::maybeAlert('high', 'Critical: Default user role changed to ' . $newRole, $ctx);
        }
    }

    public static function onUserRegister(int $userId): void
    {
        $user = get_userdata($userId);
        if (! $user instanceof \WP_User) {
            return;
        }
        if (in_array('administrator', (array) $user->roles, true)) {
            $ctx = [
                'user_id' => $userId,
                'login' => $user->user_login,
                'email' => $user->user_email,
                'actor_id' => get_current_user_id(),
                'ip' => ClientIp::get(),
            ];
            RemoteLogger::log('critical_admin_created', 'critical', 'New administrator user created', $ctx);
            WebhookNotifier::maybeAlert('high', 'Critical: New administrator user created', $ctx);
        }
    }

    private static function notifyPreviousAdmin(string $email, string $subject, string $body): void
    {
        if (! Options::loginAlertsEnabled() || ! is_email($email)) {
            return;
        }
        $site = wp_specialchars_decode((string) get_option('blogname', 'WordPress'), ENT_QUOTES);
        wp_mail($email, '[' . $site . '] ' . $subject, $body);
    }
}

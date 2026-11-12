<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Commerce;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Ids\RateLimiter;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Checkout and coupon abuse controls when WooCommerce is active.
 */
final class WooProtection
{
    public static function register(): void
    {
        if (! Options::wooProtectionEnabled() || ! class_exists('WooCommerce')) {
            return;
        }
        add_action('woocommerce_checkout_process', [self::class, 'rateCheckout'], 1);
        add_action('woocommerce_applied_coupon', [self::class, 'rateCoupon'], 1);
    }

    public static function rateCheckout(): void
    {
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        $key = 'woo_checkout_' . hash('sha256', ClientIp::get());
        if (RateLimiter::isLimited($key, 20)) {
            RemoteLogger::log('woo_rate', 'warning', 'WooCommerce checkout rate limited', [
                'ip' => ClientIp::get(),
            ]);
            wc_add_notice(__('Too many checkout attempts. Please wait and try again.', 'aria-security-suite'), 'error');
            return;
        }
        RateLimiter::hit($key, 20);
    }

    /**
     * @param mixed $code Coupon code. Unused; not typed because WooCommerce filters may change it.
     */
    public static function rateCoupon($code): void
    {
        unset($code);
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        $key = 'woo_coupon_' . hash('sha256', ClientIp::get());
        if (RateLimiter::isLimited($key, 40)) {
            RemoteLogger::log('woo_coupon', 'notice', 'WooCommerce coupon rate limited', [
                'ip' => ClientIp::get(),
            ]);
            wc_add_notice(__('Too many coupon attempts.', 'aria-security-suite'), 'error');
        }
        RateLimiter::hit($key, 40);
    }
}

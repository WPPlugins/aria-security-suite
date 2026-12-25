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
        add_filter('woocommerce_coupon_is_valid', [self::class, 'gateCouponValidation'], 1, 2);
        add_filter('woocommerce_coupon_error', [self::class, 'onCouponError'], 10, 3);
        add_action('woocommerce_applied_coupon', [self::class, 'rateCoupon'], 1);
    }

    public static function rateCheckout(): void
    {
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        $key = 'woo_checkout_' . hash('sha256', ClientIp::get());
        if (RateLimiter::isLimited($key, 40)) {
            RemoteLogger::log('woo_rate', 'warning', 'WooCommerce checkout rate limited', [
                'ip' => ClientIp::get(),
            ]);
            wc_add_notice(__('Too many checkout attempts. Please wait and try again.', 'aria-security-suite'), 'error');
            return;
        }
        RateLimiter::hit($key, 40);
    }

    /**
     * Block coupon validation before the coupon is applied when rate-limited.
     *
     * @param bool  $valid
     * @param mixed $coupon
     * @return bool
     */
    public static function gateCouponValidation($valid, $coupon)
    {
        unset($coupon);
        if (IpAccessList::isAllowlisted()) {
            return (bool) $valid;
        }
        $key = 'woo_coupon_' . hash('sha256', ClientIp::get());
        if (RateLimiter::isLimited($key, 40)) {
            RemoteLogger::log('woo_coupon', 'notice', 'WooCommerce coupon rate limited', [
                'ip' => ClientIp::get(),
            ]);
            throw new \Exception(esc_html__('Too many coupon attempts. Please try again later.', 'aria-security-suite'));
        }

        return (bool) $valid;
    }

    /**
     * Count invalid coupon attempts so coupon brute-forcing is rate-limited.
     *
     * @param string $err
     * @param int    $errCode
     * @param mixed  $coupon
     */
    public static function onCouponError($err, $errCode = 0, $coupon = null): string
    {
        unset($errCode, $coupon);
        if (! IpAccessList::isAllowlisted()) {
            $key = 'woo_coupon_' . hash('sha256', ClientIp::get());
            RateLimiter::hit($key, 40);
        }

        return (string) $err;
    }

    /**
     * @param mixed $code Coupon code.
     */
    public static function rateCoupon($code): void
    {
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        $key = 'woo_coupon_' . hash('sha256', ClientIp::get());
        if (RateLimiter::isLimited($key, 40)) {
            if (is_string($code) && $code !== '' && function_exists('WC') && WC()->cart) {
                WC()->cart->remove_coupon($code);
            }
            RemoteLogger::log('woo_coupon', 'notice', 'WooCommerce coupon rate limited', [
                'ip' => ClientIp::get(),
            ]);
            wc_add_notice(__('Too many coupon attempts.', 'aria-security-suite'), 'error');

            return;
        }
        RateLimiter::hit($key, 40);
    }
}

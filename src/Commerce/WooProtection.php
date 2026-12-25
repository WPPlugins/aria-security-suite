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
        add_action('wc_ajax_apply_coupon', [self::class, 'gateAjaxCoupon'], 1);
        add_action('wp_ajax_woocommerce_apply_coupon', [self::class, 'gateAjaxCoupon'], 1);
        add_action('wp_ajax_nopriv_woocommerce_apply_coupon', [self::class, 'gateAjaxCoupon'], 1);
        add_filter('rest_pre_dispatch', [self::class, 'gateStoreApi'], 5, 3);
        add_filter('woocommerce_coupon_is_valid', [self::class, 'gateCouponValidation'], 1, 2);
        add_filter('woocommerce_coupon_error', [self::class, 'onCouponError'], 10, 3);
        add_action('woocommerce_applied_coupon', [self::class, 'rateCoupon'], 1);
    }

    /**
     * Gate coupon rate limits before WooCommerce checks coupon existence (prevents coupon oracle).
     */
    public static function gateAjaxCoupon(): void
    {
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        $key = 'woo_coupon_' . hash('sha256', ClientIp::get());
        if (RateLimiter::isLimited($key, 40)) {
            RemoteLogger::log('woo_coupon', 'notice', 'WooCommerce coupon rate limited', [
                'ip' => ClientIp::get(),
            ]);
            if (function_exists('wc_add_notice') && function_exists('wc_print_notices')) {
                wc_add_notice(__('Too many coupon attempts. Please try again later.', 'aria-security-suite'), 'error');
                wc_print_notices();
            }
            wp_die('', '', ['response' => 429]);
        }
    }

    /**
     * Protect WooCommerce Block Checkout and Store API coupon endpoints.
     *
     * @param mixed            $result
     * @param \WP_REST_Server  $server
     * @param \WP_REST_Request $request
     * @return mixed
     */
    public static function gateStoreApi($result, $server, $request)
    {
        unset($server);
        if (IpAccessList::isAllowlisted() || ! ($request instanceof \WP_REST_Request)) {
            return $result;
        }
        if (strtoupper($request->get_method()) !== 'POST') {
            return $result;
        }
        $route = (string) $request->get_route();
        if (preg_match('#^/wc/store(?:/v\d+)?/checkout$#', $route)) {
            $key = 'woo_checkout_' . hash('sha256', ClientIp::get());
            if (RateLimiter::isLimited($key, 40)) {
                RemoteLogger::log('woo_rate', 'warning', 'WooCommerce Store API checkout rate limited', [
                    'ip' => ClientIp::get(),
                ]);

                return new \WP_Error('ariasesu_woo_rate', __('Too many checkout attempts. Please wait and try again.', 'aria-security-suite'), ['status' => 429]);
            }
            RateLimiter::hit($key, 40);
        } elseif (preg_match('#^/wc/store(?:/v\d+)?/cart/apply-coupon$#', $route)) {
            $key = 'woo_coupon_' . hash('sha256', ClientIp::get());
            if (RateLimiter::isLimited($key, 40)) {
                RemoteLogger::log('woo_coupon', 'notice', 'WooCommerce Store API coupon rate limited', [
                    'ip' => ClientIp::get(),
                ]);

                return new \WP_Error('ariasesu_woo_coupon', __('Too many coupon attempts. Please try again later.', 'aria-security-suite'), ['status' => 429]);
            }
            RateLimiter::hit($key, 40);
        }

        return $result;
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

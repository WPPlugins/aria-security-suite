<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Firewall\IpAccessList;
use AriaSecuritySuite\Ip\ClientIp;
use AriaSecuritySuite\Logging\RemoteLogger;
use AriaSecuritySuite\Settings\Options;

/**
 * Extra rate limits for REST, comments, password reset, and XML-RPC.
 */
final class EndpointRateLimit
{
    public static function register(): void
    {
        if (! Options::endpointRateLimitEnabled()) {
            return;
        }
        add_filter('rest_pre_dispatch', [self::class, 'onRest'], 5, 3);
        add_filter('preprocess_comment', [self::class, 'onComment'], 5);
        add_action('lostpassword_post', [self::class, 'onLostPassword'], 5, 2);
        add_filter('xmlrpc_enabled', [self::class, 'onXmlrpcGate'], 5);
        add_action('init', [self::class, 'onXmlrpcRequest'], -4);
    }

    /**
     * @param mixed           $result
     * @param \WP_REST_Server $server
     * @param \WP_REST_Request $request
     * @return mixed
     */
    public static function onRest($result, $server, $request)
    {
        unset($server);
        if (is_user_logged_in() || IpAccessList::isAllowlisted()) {
            return $result;
        }
        $route = $request instanceof \WP_REST_Request ? (string) $request->get_route() : '';
        if (strpos($route, '/aria-security-suite/') === 0) {
            return $result;
        }
        if (self::limited('rest')) {
            return new \WP_Error('ariasesu_rate', __('Too many requests.', 'aria-security-suite'), ['status' => 429]);
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $comment
     * @return array<string, mixed>
     */
    public static function onComment(array $comment): array
    {
        if (is_user_logged_in() || IpAccessList::isAllowlisted()) {
            return $comment;
        }
        if (self::limited('comment')) {
            wp_die(esc_html__('Too many comments. Try again later.', 'aria-security-suite'), '', ['response' => 429]);
        }

        return $comment;
    }

    /**
     * @param \WP_Error      $errors
     * @param \WP_User|false $user
     */
    public static function onLostPassword($errors, $user): void
    {
        unset($user);
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        if (self::limited('lostpass')) {
            $errors->add('ariasesu_rate', __('Too many password reset attempts.', 'aria-security-suite'));
        }
    }

    public static function onXmlrpcRequest(): void
    {
        if (! defined('XMLRPC_REQUEST') || ! XMLRPC_REQUEST) {
            return;
        }
        if (IpAccessList::isAllowlisted()) {
            return;
        }
        if (self::limited('xmlrpc')) {
            status_header(429);
            nocache_headers();
            echo esc_html__('Too many XML-RPC requests.', 'aria-security-suite');
            exit;
        }
    }

    /**
     * @param bool $enabled
     */
    public static function onXmlrpcGate($enabled)
    {
        if (! $enabled || IpAccessList::isAllowlisted()) {
            return $enabled;
        }
        if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
            return $enabled;
        }
        if (self::limited('xmlrpc')) {
            return false;
        }

        return $enabled;
    }

    private static function limited(string $bucket): bool
    {
        $ip = ClientIp::get();
        $key = $bucket . '_' . hash('sha256', $ip);
        if (RateLimiter::isLimited($key, 0)) {
            RemoteLogger::log('endpoint_rate', 'notice', 'Endpoint rate limited', [
                'bucket' => $bucket,
                'ip' => $ip,
            ]);

            return true;
        }
        RateLimiter::hit($key, 0);

        return false;
    }
}

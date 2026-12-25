<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Ids;

if (! defined('ABSPATH')) {
    exit;
}

use AriaSecuritySuite\Settings\Options;

final class XmlrpcControl
{
    public static function register(): void
    {
        add_filter('xmlrpc_enabled', [self::class, 'filterXmlrpc'], 10, 1);
        add_filter('xmlrpc_methods', [self::class, 'filterMethods'], 999);
        add_action('init', [self::class, 'maybeBlockXmlrpcRequest'], -10);
    }

    public static function maybeBlockXmlrpcRequest(): void
    {
        if (! defined('XMLRPC_REQUEST') || ! XMLRPC_REQUEST) {
            return;
        }
        if (Options::getXmlrpcMode() === 'disabled' || Options::xmlrpcDisabled()) {
            status_header(403);
            nocache_headers();
            echo esc_html__('XML-RPC services are disabled on this site.', 'aria-security-suite');
            exit;
        }
    }

    /**
     * @param bool $enabled
     * @return bool
     */
    public static function filterXmlrpc($enabled)
    {
        if (Options::getXmlrpcMode() === 'disabled' || Options::xmlrpcDisabled()) {
            return false;
        }

        return (bool) $enabled;
    }

    /**
     * @param array<string, callable> $methods
     * @return array<string, callable>
     */
    public static function filterMethods(array $methods): array
    {
        $mode = Options::getXmlrpcMode();
        if ($mode === 'disabled' || Options::xmlrpcDisabled()) {
            return [];
        }
        if ($mode !== 'pingback') {
            return $methods;
        }
        $keep = [];
        foreach (['pingback.ping', 'pingback.extensions.getPingbacks'] as $name) {
            if (isset($methods[$name])) {
                $keep[$name] = $methods[$name];
            }
        }

        return $keep;
    }
}

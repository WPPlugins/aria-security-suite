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
        add_filter('xmlrpc_methods', [self::class, 'filterMethods']);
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
        if (Options::getXmlrpcMode() !== 'pingback') {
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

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
    }

    /**
     * @param bool $enabled
     * @return bool
     */
    public static function filterXmlrpc($enabled)
    {
        if (Options::xmlrpcDisabled()) {
            return false;
        }

        return (bool) $enabled;
    }
}

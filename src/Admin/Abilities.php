<?php

declare(strict_types=1);

namespace AriaSecuritySuite\Admin;

if (! defined('ABSPATH')) {
    exit;
}

/**
 * Registers a read-only ability for the WordPress Abilities API (6.9+).
 */
final class Abilities
{
    public static function register(): void
    {
        add_action('wp_abilities_api_categories_init', [self::class, 'registerCategory']);
        add_action('wp_abilities_api_init', [self::class, 'registerAbilities']);
    }

    public static function registerCategory(): void
    {
        if (! function_exists('wp_register_ability_category')) {
            return;
        }

        wp_register_ability_category(
            'aria-security',
            [
                'label' => __('Aria Security', 'aria-security-suite'),
                'description' => __('Read-only security posture for this site.', 'aria-security-suite'),
            ]
        );
    }

    public static function registerAbilities(): void
    {
        if (! function_exists('wp_register_ability')) {
            return;
        }

        wp_register_ability(
            'aria-security-suite/get-security-score',
            [
                'label' => __('Get security score', 'aria-security-suite'),
                'description' => __('Returns the local Aria security score, grade, and recommended fixes. Does not include secrets, logs, or visitor data.', 'aria-security-suite'),
                'category' => 'aria-security',
                'output_schema' => [
                    'type' => 'object',
                    'properties' => [
                        'score' => [
                            'type' => 'integer',
                            'description' => __('Current score from 0 to 100.', 'aria-security-suite'),
                        ],
                        'max_score' => [
                            'type' => 'integer',
                        ],
                        'grade' => [
                            'type' => 'string',
                            'enum' => ['A', 'B', 'C', 'D', 'F'],
                        ],
                        'recommendations' => [
                            'type' => 'array',
                            'items' => [
                                'type' => 'string',
                            ],
                        ],
                        'plugin_version' => [
                            'type' => 'string',
                        ],
                    ],
                    'required' => ['score', 'max_score', 'grade', 'recommendations', 'plugin_version'],
                    'additionalProperties' => false,
                ],
                'execute_callback' => static function (): array {
                    $score = SecurityScore::calculate();

                    return [
                        'score' => (int) $score['score'],
                        'max_score' => (int) $score['max_score'],
                        'grade' => (string) $score['grade'],
                        'recommendations' => array_values(array_map('strval', $score['recommendations'])),
                        'plugin_version' => ARIASECU_VERSION,
                    ];
                },
                'permission_callback' => static function (): bool {
                    return current_user_can('manage_options');
                },
                'meta' => [
                    'annotations' => [
                        'readonly' => true,
                        'destructive' => false,
                        'idempotent' => true,
                    ],
                    'public' => true,
                    'show_in_rest' => true,
                ],
            ]
        );

        wp_register_ability(
            'aria-security-suite/get-recent-events',
            [
                'label' => __('Get recent security events', 'aria-security-suite'),
                'description' => __('Returns aggregated event counts by type for the last 24 hours.', 'aria-security-suite'),
                'category' => 'aria-security',
                'output_schema' => [
                    'type' => 'object',
                    'properties' => [
                        'counts_24h' => ['type' => 'object'],
                        'total_24h' => ['type' => 'integer'],
                    ],
                    'required' => ['counts_24h', 'total_24h'],
                ],
                'execute_callback' => static function (): array {
                    $counts = \AriaSecuritySuite\Database\EventsRepository::countsByTypeSince(time() - DAY_IN_SECONDS);

                    return [
                        'counts_24h' => $counts !== [] ? $counts : new \stdClass(),
                        'total_24h' => array_sum($counts),
                    ];
                },
                'permission_callback' => static function (): bool {
                    return current_user_can('manage_options');
                },
                'meta' => [
                    'annotations' => ['readonly' => true, 'destructive' => false, 'idempotent' => true],
                    'public' => true,
                    'show_in_rest' => true,
                ],
            ]
        );

        wp_register_ability(
            'aria-security-suite/get-environment-health',
            [
                'label' => __('Get environment security health', 'aria-security-suite'),
                'description' => __('Returns PHP, HTTPS, debug flags, and file permission audit checks.', 'aria-security-suite'),
                'category' => 'aria-security',
                'output_schema' => [
                    'type' => 'object',
                    'properties' => [
                        'checks' => ['type' => 'array'],
                    ],
                    'required' => ['checks'],
                ],
                'execute_callback' => static function (): array {
                    return ['checks' => \AriaSecuritySuite\Hardening\EnvironmentAudit::run()];
                },
                'permission_callback' => static function (): bool {
                    return current_user_can('manage_options');
                },
                'meta' => [
                    'annotations' => ['readonly' => true, 'destructive' => false, 'idempotent' => true],
                    'public' => true,
                    'show_in_rest' => true,
                ],
            ]
        );

        wp_register_ability(
            'aria-security-suite/get-lockouts',
            [
                'label' => __('Get active lockouts summary', 'aria-security-suite'),
                'description' => __('Returns counts of active temporary bans, rate-limited buckets, and blocklist entries.', 'aria-security-suite'),
                'category' => 'aria-security',
                'output_schema' => [
                    'type' => 'object',
                    'properties' => [
                        'temp_bans_count' => ['type' => 'integer'],
                        'rate_buckets_count' => ['type' => 'integer'],
                        'blocklist_count' => ['type' => 'integer'],
                    ],
                    'required' => ['temp_bans_count', 'rate_buckets_count', 'blocklist_count'],
                ],
                'execute_callback' => static function (): array {
                    $ov = \AriaSecuritySuite\Ids\LockoutManager::overview();

                    return [
                        'temp_bans_count' => count($ov['temp_bans']),
                        'rate_buckets_count' => count($ov['rate_buckets']),
                        'blocklist_count' => count($ov['blocklist']),
                    ];
                },
                'permission_callback' => static function (): bool {
                    return current_user_can('manage_options');
                },
                'meta' => [
                    'annotations' => ['readonly' => true, 'destructive' => false, 'idempotent' => true],
                    'public' => true,
                    'show_in_rest' => true,
                ],
            ]
        );

        wp_register_ability(
            'aria-security-suite/get-persistence-audit',
            [
                'label' => __('Get persistence & rogue admin audit', 'aria-security-suite'),
                'description' => __('Checks for unrecognized administrator accounts, MU-plugins, Drop-ins, and new cron hooks.', 'aria-security-suite'),
                'category' => 'aria-security',
                'output_schema' => [
                    'type' => 'object',
                    'properties' => [
                        'rogue_admins_count' => ['type' => 'integer'],
                        'changed_mu_plugins' => ['type' => 'array'],
                        'changed_dropins' => ['type' => 'array'],
                        'new_cron_hooks' => ['type' => 'array'],
                    ],
                    'required' => ['rogue_admins_count', 'changed_mu_plugins', 'changed_dropins', 'new_cron_hooks'],
                ],
                'execute_callback' => static function (): array {
                    $report = \AriaSecuritySuite\Integrity\PersistenceAuditor::runAudit(false);

                    return [
                        'rogue_admins_count' => count((array) ($report['rogue_admins'] ?? [])),
                        'changed_mu_plugins' => array_values((array) ($report['changed_mu_plugins'] ?? [])),
                        'changed_dropins' => array_values((array) ($report['changed_dropins'] ?? [])),
                        'new_cron_hooks' => array_values((array) ($report['new_cron_hooks'] ?? [])),
                    ];
                },
                'permission_callback' => static function (): bool {
                    return current_user_can('manage_options');
                },
                'meta' => [
                    'annotations' => ['readonly' => true, 'destructive' => false, 'idempotent' => true],
                    'public' => true,
                    'show_in_rest' => true,
                ],
            ]
        );
    }
}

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
                ],
            ]
        );
    }
}

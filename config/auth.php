<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Default Authentication Guard
    |--------------------------------------------------------------------------
    */
    'default' => env('AUTH_GUARD', 'jwt'),

    /*
    |--------------------------------------------------------------------------
    | Authentication Guards
    |--------------------------------------------------------------------------
    */
    'guards' => [
        'jwt' => [
            'driver' => 'jwt',
            'provider' => 'users',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | User Providers
    |--------------------------------------------------------------------------
    */
    'providers' => [
        'users' => [
            'driver' => 'database',
            'table' => 'users',
            'model' => App\Models\User::class,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | JWT Configuration
    |--------------------------------------------------------------------------
    */
    'jwt' => [
        // Secret key para assinar tokens
        'secret' => env('JWT_SECRET'),
        
        // Algoritmo de assinatura
        'algo' => env('JWT_ALGO', 'HS256'),
        
        // TTL do token em minutos
        'ttl' => env('JWT_TTL', 60),
        
        // TTL do refresh token em minutos
        'refresh_ttl' => env('JWT_REFRESH_TTL', 20160), // 14 dias
        
        // Permitir refresh de tokens?
        'allow_refresh' => env('JWT_ALLOW_REFRESH', true),
        
        // Blacklist habilitada?
        'blacklist_enabled' => env('JWT_BLACKLIST_ENABLED', true),
        
        // Tamanho da blacklist (Swoole Table)
        'blacklist_size' => env('JWT_BLACKLIST_SIZE', 100000),
    ],

    /*
    |--------------------------------------------------------------------------
    | Password Hashing
    |--------------------------------------------------------------------------
    */
    'password' => [
        'algorithm' => PASSWORD_ARGON2ID,
        'options' => [
            'memory_cost' => 65536,
            'time_cost' => 4,
            'threads' => 1,
        ],
    ],
];

<?php

declare(strict_types=1);

if (!function_exists('auth')) {
    /**
     * Get AuthManager instance or guard
     * 
     * Performance: O(1) - singleton
     * 
     * @param string|null $guard
     * @return \Alphavel\Auth\AuthManager|\Alphavel\Auth\Guards\JWTGuard
     */
    function auth(?string $guard = null)
    {
        $auth = app('auth');
        
        return $guard ? $auth->guard($guard) : $auth;
    }
}

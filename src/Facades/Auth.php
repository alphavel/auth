<?php

declare(strict_types=1);

namespace Alphavel\Auth\Facades;

use Alphavel\Framework\Facade;

/**
 * Auth Facade
 * 
 * @method static \Alphavel\Auth\Guards\JWTGuard guard(?string $name = null)
 * @method static \Alphavel\Auth\Contracts\Authenticatable|null user()
 * @method static bool check()
 * @method static mixed id()
 * @method static bool attempt(array $credentials)
 * @method static void login(\Alphavel\Auth\Contracts\Authenticatable $user)
 * @method static void logout()
 * @method static string|null token()
 * @method static void setToken(string $token)
 * 
 * @see \Alphavel\Auth\AuthManager
 */
class Auth extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'auth';
    }
}

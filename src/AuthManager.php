<?php

declare(strict_types=1);

namespace Alphavel\Auth;

use Alphavel\Auth\Guards\JWTGuard;
use Alphavel\Auth\Contracts\Authenticatable;

/**
 * Auth Manager - Manages authentication guards
 * 
 * Performance: Singleton guard instances (lazy loaded)
 */
class AuthManager
{
    private array $guards = [];
    private array $config;
    private $app;
    
    public function __construct($app, array $config)
    {
        $this->app = $app;
        $this->config = $config;
    }
    
    /**
     * Get guard instance (lazy loaded, cached)
     * 
     * Performance: O(1) after first call
     */
    public function guard(?string $name = null): JWTGuard
    {
        $name = $name ?? $this->config['default'];
        
        // Fast path: already instantiated
        if (isset($this->guards[$name])) {
            return $this->guards[$name];
        }
        
        // Create and cache guard
        $this->guards[$name] = $this->createGuard($name);
        
        return $this->guards[$name];
    }
    
    /**
     * Create guard instance
     */
    private function createGuard(string $name): JWTGuard
    {
        $config = $this->config['guards'][$name] ?? [];
        
        // Create JWT instance
        $jwtConfig = $this->config['jwt'];
        $jwt = new JWT(
            $jwtConfig['secret'],
            $jwtConfig['algo'],
            $jwtConfig['ttl'] * 60 // Convert minutes to seconds
        );
        
        // Create user provider callback
        $providerConfig = $this->config['providers'][$config['provider']] ?? [];
        $userProvider = $this->createUserProvider($providerConfig);
        
        return new JWTGuard($jwt, $userProvider);
    }
    
    /**
     * Create user provider callback
     * 
     * Performance: Returns callable for lazy DB queries
     */
    private function createUserProvider(array $config): callable
    {
        $modelClass = $config['model'] ?? null;
        
        if (!$modelClass) {
            throw new \RuntimeException('User model not configured');
        }
        
        // Return closure that loads user by ID or identifier
        return function ($identifier, string $field = 'id') use ($modelClass) {
            // Use Model::find() or Model::where()
            if ($field === 'id') {
                return $modelClass::find($identifier);
            }
            
            return $modelClass::where($field, $identifier)->first();
        };
    }
    
    /**
     * Proxy to default guard
     */
    public function __call(string $method, array $args)
    {
        return $this->guard()->$method(...$args);
    }
}

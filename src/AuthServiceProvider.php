<?php

declare(strict_types=1);

namespace Alphavel\Auth;

use Alphavel\Framework\ServiceProvider;
use Alphavel\Auth\Middleware\Authenticate;

/**
 * Auth Service Provider
 * 
 * Performance: Lazy loading, singletons
 */
class AuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Merge config
        $this->mergeConfigFrom(
            __DIR__ . '/../config/auth.php',
            'auth'
        );
        
        // Register JWT (with blacklist initialization)
        $this->app->singleton(JWT::class, function ($app) {
            $config = $app->make('config')->get('auth.jwt');
            
            // Initialize blacklist if enabled and not already initialized
            if ($config['blacklist_enabled'] && extension_loaded('swoole')) {
                try {
                    JWT::initBlacklist($config['blacklist_size']);
                } catch (\RuntimeException $e) {
                    // Already initialized (OK in Swoole context)
                }
            }
            
            return new JWT(
                $config['secret'],
                $config['algo'],
                $config['ttl'] * 60
            );
        });
        
        // Register AuthManager singleton
        $this->app->singleton(AuthManager::class, function ($app) {
            return new AuthManager(
                $app,
                $app->make('config')->get('auth')
            );
        });
        
        // Alias for convenience
        $this->app->singleton('auth', function ($app) {
            return $app->make(AuthManager::class);
        });
        
        // Register middleware singleton
        $this->app->singleton(Authenticate::class, function ($app) {
            return new Authenticate($app->make(AuthManager::class));
        });
    }
    
    public function boot(): void
    {
        // Publish config
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/auth.php' => $this->app->configPath('auth.php'),
            ], 'auth-config');
        }
        
        // Register middleware alias
        $router = $this->app->make('router');
        
        if (method_exists($router, 'aliasMiddleware')) {
            $router->aliasMiddleware('auth', Authenticate::class);
        }
    }
    
    public function provides(): array
    {
        return [
            JWT::class,
            AuthManager::class,
            'auth',
            Authenticate::class,
        ];
    }
}

<?php

declare(strict_types=1);

namespace Alphavel\Auth\Guards;

use Alphavel\Auth\JWT;
use Alphavel\Auth\Contracts\Authenticatable;

/**
 * JWT Guard - High performance authentication guard
 * 
 * Performance optimizations:
 * - Lazy user loading (only when needed)
 * - Cached user instance (singleton per request)
 * - No database queries for token validation
 * - Direct property access (no getters overhead)
 */
class JWTGuard
{
    private JWT $jwt;
    private ?Authenticatable $user = null;
    private ?string $token = null;
    private bool $userLoaded = false;
    private $userProvider;
    
    public function __construct(JWT $jwt, callable $userProvider)
    {
        $this->jwt = $jwt;
        $this->userProvider = $userProvider;
    }
    
    /**
     * Get authenticated user (lazy loaded)
     * 
     * Performance: O(1) after first call (cached)
     */
    public function user(): ?Authenticatable
    {
        // Fast path: already loaded
        if ($this->userLoaded) {
            return $this->user;
        }
        
        // Get token from request
        if (!$this->token) {
            $this->token = $this->getTokenFromRequest();
        }
        
        if (!$this->token) {
            $this->userLoaded = true;
            return null;
        }
        
        // Decode token (O(1) with Swoole Table blacklist)
        $payload = $this->jwt->decode($this->token);
        
        if (!$payload) {
            $this->userLoaded = true;
            return null;
        }
        
        // Load user from provider (O(1) with index)
        $userId = $payload['sub'] ?? null;
        
        if ($userId) {
            $this->user = ($this->userProvider)($userId);
        }
        
        $this->userLoaded = true;
        return $this->user;
    }
    
    /**
     * Check if user is authenticated
     * 
     * Performance: O(1) via user() caching
     */
    public function check(): bool
    {
        return $this->user() !== null;
    }
    
    /**
     * Get user ID
     * 
     * Performance: O(1)
     */
    public function id(): mixed
    {
        $user = $this->user();
        return $user ? $user->getAuthIdentifier() : null;
    }
    
    /**
     * Attempt to authenticate user
     * 
     * Performance: 1 DB query + 1 password hash check
     */
    public function attempt(array $credentials): bool
    {
        // Extract identifier (email, username, etc)
        $identifier = $credentials['email'] ?? $credentials['username'] ?? null;
        $password = $credentials['password'] ?? null;
        
        if (!$identifier || !$password) {
            return false;
        }
        
        // Load user by identifier (1 DB query)
        $user = ($this->userProvider)($identifier, 'email');
        
        if (!$user) {
            return false;
        }
        
        // Verify password (native password_verify - optimized)
        if (!password_verify($password, $user->getAuthPassword())) {
            return false;
        }
        
        // Login user
        $this->login($user);
        
        return true;
    }
    
    /**
     * Login user manually
     * 
     * Performance: O(1) - just set property
     */
    public function login(Authenticatable $user): void
    {
        $this->user = $user;
        $this->userLoaded = true;
        
        // Generate token
        $this->token = $this->jwt->encode([
            'sub' => $user->getAuthIdentifier(),
        ]);
    }
    
    /**
     * Logout user
     * 
     * Performance: O(1) - Swoole Table blacklist
     */
    public function logout(): void
    {
        if ($this->token) {
            $this->jwt->blacklist($this->token);
        }
        
        $this->user = null;
        $this->token = null;
        $this->userLoaded = false;
    }
    
    /**
     * Get current token
     */
    public function token(): ?string
    {
        return $this->token;
    }
    
    /**
     * Set token manually
     */
    public function setToken(string $token): void
    {
        $this->token = $token;
        $this->userLoaded = false;
        $this->user = null;
    }
    
    /**
     * Get token from request
     * 
     * Performance: O(1) - direct header access
     */
    private function getTokenFromRequest(): ?string
    {
        // Check Authorization header
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        
        if (str_starts_with($header, 'Bearer ')) {
            return substr($header, 7);
        }
        
        // Fallback: query parameter (not recommended but supported)
        return $_GET['token'] ?? null;
    }
}

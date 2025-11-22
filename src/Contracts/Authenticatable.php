<?php

declare(strict_types=1);

namespace Alphavel\Auth\Contracts;

/**
 * Authenticatable contract
 * 
 * Implement this interface in your User model
 */
interface Authenticatable
{
    /**
     * Get unique identifier for authentication
     * Usually the user ID
     */
    public function getAuthIdentifier(): mixed;
    
    /**
     * Get hashed password for authentication
     */
    public function getAuthPassword(): string;
}

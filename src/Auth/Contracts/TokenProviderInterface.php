<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Auth\Contracts;

/**
 * Token Provider Interface
 * 
 * Common interface for all token providers (JWT, PASETO, OAuth)
 */
interface TokenProviderInterface
{
    /**
     * Create a new token with the given payload
     */
    public function createToken(array $payload, int $expiresIn): string;
    
    /**
     * Verify and decode a token
     */
    public function verifyToken(string $token): array;
    
    /**
     * Get token information without verification
     */
    public function getTokenInfo(string $token): array;
    
    /**
     * Check if provider supports token refresh
     */
    public function supportsRefresh(): bool;
    
    /**
     * Refresh a token (if supported)
     */
    public function refreshToken(string $refreshToken): array;
    
    /**
     * Check if provider supports token revocation
     */
    public function supportsRevocation(): bool;
    
    /**
     * Revoke a token (if supported)
     */
    public function revokeToken(string $token): bool;
    
    /**
     * Get provider name
     */
    public function getName(): string;
}
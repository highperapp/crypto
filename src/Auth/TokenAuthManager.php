<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Auth;

use HighPerApp\HighPer\Crypto\Auth\Providers\JWTProvider;
use HighPerApp\HighPer\Crypto\Auth\Providers\PasetoProvider;
use HighPerApp\HighPer\Crypto\Auth\Providers\OAuthProvider;
use HighPerApp\HighPer\Crypto\Auth\Contracts\TokenProviderInterface;
use HighPerApp\HighPer\Crypto\Exceptions\TokenException;
use HighPerApp\HighPer\Crypto\Exceptions\UnsupportedProviderException;

/**
 * Token Authentication Manager
 * 
 * Manages token-based authentication with support for JWT, PASETO, and OAuth
 * Provider selection is controlled via environment variables
 */
class TokenAuthManager
{
    private TokenProviderInterface $provider;
    private array $config;
    
    public function __construct(array $config = [])
    {
        $this->config = array_merge($this->getDefaultConfig(), $config);
        $this->provider = $this->createProvider();
    }
    
    /**
     * Create token with payload
     */
    public async function createToken(array $payload, ?int $expiresIn = null): string
    {
        return await $this->provider->createToken($payload, $expiresIn ?? $this->config['default_expires_in']);
    }
    
    /**
     * Verify and decode token
     */
    public async function verifyToken(string $token): array
    {
        return await $this->provider->verifyToken($token);
    }
    
    /**
     * Refresh token (if supported by provider)
     */
    public async function refreshToken(string $refreshToken): array
    {
        if (!$this->provider->supportsRefresh()) {
            throw new TokenException('Token refresh not supported by current provider');
        }
        
        return await $this->provider->refreshToken($refreshToken);
    }
    
    /**
     * Revoke token (if supported by provider)
     */
    public async function revokeToken(string $token): bool
    {
        if (!$this->provider->supportsRevocation()) {
            throw new TokenException('Token revocation not supported by current provider');
        }
        
        return await $this->provider->revokeToken($token);
    }
    
    /**
     * Get token information
     */
    public async function getTokenInfo(string $token): array
    {
        return await $this->provider->getTokenInfo($token);
    }
    
    /**
     * Check if token is valid
     */
    public async function isTokenValid(string $token): bool
    {
        try {
            await $this->verifyToken($token);
            return true;
        } catch (TokenException $e) {
            return false;
        }
    }
    
    /**
     * Get current provider name
     */
    public function getProviderName(): string
    {
        return $this->config['provider'];
    }
    
    /**
     * Get provider instance
     */
    public function getProvider(): TokenProviderInterface
    {
        return $this->provider;
    }
    
    /**
     * Create appropriate token provider based on configuration
     */
    private function createProvider(): TokenProviderInterface
    {
        $provider = strtolower($this->config['provider']);
        
        switch ($provider) {
            case 'jwt':
                return new JWTProvider($this->config['jwt'] ?? []);
                
            case 'paseto':
                return new PasetoProvider($this->config['paseto'] ?? []);
                
            case 'oauth':
                return new OAuthProvider($this->config['oauth'] ?? []);
                
            default:
                throw new UnsupportedProviderException("Unsupported token provider: {$provider}");
        }
    }
    
    /**
     * Get default configuration
     */
    private function getDefaultConfig(): array
    {
        return [
            'provider' => $_ENV['HIGHPER_TOKEN_PROVIDER'] ?? 'jwt',
            'default_expires_in' => (int)($_ENV['HIGHPER_TOKEN_EXPIRES_IN'] ?? 3600),
            
            // JWT Configuration
            'jwt' => [
                'enabled' => ($_ENV['HIGHPER_JWT_ENABLED'] ?? 'true') === 'true',
                'secret' => $_ENV['HIGHPER_JWT_SECRET'] ?? 'your-jwt-secret-key',
                'algorithm' => $_ENV['HIGHPER_JWT_ALGORITHM'] ?? 'HS256',
                'issuer' => $_ENV['HIGHPER_JWT_ISSUER'] ?? 'highper-framework',
                'audience' => $_ENV['HIGHPER_JWT_AUDIENCE'] ?? 'highper-app',
                'leeway' => (int)($_ENV['HIGHPER_JWT_LEEWAY'] ?? 60),
            ],
            
            // PASETO Configuration
            'paseto' => [
                'enabled' => ($_ENV['HIGHPER_PASETO_ENABLED'] ?? 'false') === 'true',
                'version' => $_ENV['HIGHPER_PASETO_VERSION'] ?? 'v4',
                'purpose' => $_ENV['HIGHPER_PASETO_PURPOSE'] ?? 'local',
                'key' => $_ENV['HIGHPER_PASETO_KEY'] ?? null,
                'public_key' => $_ENV['HIGHPER_PASETO_PUBLIC_KEY'] ?? null,
                'private_key' => $_ENV['HIGHPER_PASETO_PRIVATE_KEY'] ?? null,
                'issuer' => $_ENV['HIGHPER_PASETO_ISSUER'] ?? 'highper-framework',
                'audience' => $_ENV['HIGHPER_PASETO_AUDIENCE'] ?? 'highper-app',
            ],
            
            // OAuth Configuration
            'oauth' => [
                'enabled' => ($_ENV['HIGHPER_OAUTH_ENABLED'] ?? 'false') === 'true',
                'server_type' => $_ENV['HIGHPER_OAUTH_SERVER_TYPE'] ?? 'authorization_code',
                'client_id' => $_ENV['HIGHPER_OAUTH_CLIENT_ID'] ?? null,
                'client_secret' => $_ENV['HIGHPER_OAUTH_CLIENT_SECRET'] ?? null,
                'redirect_uri' => $_ENV['HIGHPER_OAUTH_REDIRECT_URI'] ?? null,
                'authorization_endpoint' => $_ENV['HIGHPER_OAUTH_AUTH_ENDPOINT'] ?? null,
                'token_endpoint' => $_ENV['HIGHPER_OAUTH_TOKEN_ENDPOINT'] ?? null,
                'introspection_endpoint' => $_ENV['HIGHPER_OAUTH_INTROSPECTION_ENDPOINT'] ?? null,
                'revocation_endpoint' => $_ENV['HIGHPER_OAUTH_REVOCATION_ENDPOINT'] ?? null,
                'scopes' => explode(',', $_ENV['HIGHPER_OAUTH_SCOPES'] ?? 'read,write'),
                'state_generator' => $_ENV['HIGHPER_OAUTH_STATE_GENERATOR'] ?? 'random',
                'pkce_enabled' => ($_ENV['HIGHPER_OAUTH_PKCE_ENABLED'] ?? 'true') === 'true',
            ]
        ];
    }
}
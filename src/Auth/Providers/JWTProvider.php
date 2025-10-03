<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Auth\Providers;

use HighPerApp\HighPer\Crypto\Auth\Contracts\TokenProviderInterface;
use HighPerApp\HighPer\Crypto\Exceptions\TokenException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\SignatureInvalidException;

/**
 * JWT Token Provider
 * 
 * Implements JWT token creation and verification using Firebase JWT library
 */
class JWTProvider implements TokenProviderInterface
{
    private array $config;
    
    public function __construct(array $config)
    {
        $this->config = $config;
        
        if (empty($this->config['secret'])) {
            throw new TokenException('JWT secret key is required');
        }
    }
    
    public async function createToken(array $payload, int $expiresIn): string
    {
        $now = time();
        
        $claims = array_merge($payload, [
            'iss' => $this->config['issuer'],
            'aud' => $this->config['audience'],
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $expiresIn,
            'jti' => bin2hex(random_bytes(16)), // Unique token ID
        ]);
        
        try {
            return JWT::encode($claims, $this->config['secret'], $this->config['algorithm']);
        } catch (\Exception $e) {
            throw new TokenException('Failed to create JWT token: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public async function verifyToken(string $token): array
    {
        try {
            JWT::$leeway = $this->config['leeway'] ?? 60;
            
            $decoded = JWT::decode($token, new Key($this->config['secret'], $this->config['algorithm']));
            
            return (array) $decoded;
        } catch (ExpiredException $e) {
            throw new TokenException('Token has expired', 0, $e);
        } catch (BeforeValidException $e) {
            throw new TokenException('Token not yet valid', 0, $e);
        } catch (SignatureInvalidException $e) {
            throw new TokenException('Token signature is invalid', 0, $e);
        } catch (\Exception $e) {
            throw new TokenException('Invalid token: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public async function getTokenInfo(string $token): array
    {
        try {
            // Decode without verification to get token info
            $parts = explode('.', $token);
            if (count($parts) !== 3) {
                throw new TokenException('Invalid JWT format');
            }
            
            $payload = json_decode(JWT::urlsafeB64Decode($parts[1]), true);
            
            return [
                'type' => 'JWT',
                'algorithm' => $this->config['algorithm'],
                'issuer' => $payload['iss'] ?? null,
                'audience' => $payload['aud'] ?? null,
                'issued_at' => $payload['iat'] ?? null,
                'expires_at' => $payload['exp'] ?? null,
                'not_before' => $payload['nbf'] ?? null,
                'token_id' => $payload['jti'] ?? null,
                'is_expired' => isset($payload['exp']) && $payload['exp'] < time(),
            ];
        } catch (\Exception $e) {
            throw new TokenException('Failed to get token info: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public function supportsRefresh(): bool
    {
        return false; // JWT doesn't support refresh by design
    }
    
    public async function refreshToken(string $refreshToken): array
    {
        throw new TokenException('JWT does not support token refresh');
    }
    
    public function supportsRevocation(): bool
    {
        return false; // JWT is stateless, cannot be revoked without external store
    }
    
    public async function revokeToken(string $token): bool
    {
        throw new TokenException('JWT does not support token revocation');
    }
    
    public function getName(): string
    {
        return 'JWT';
    }
}
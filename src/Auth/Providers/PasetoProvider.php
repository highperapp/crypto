<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Auth\Providers;

use HighPerApp\HighPer\Crypto\Auth\Contracts\TokenProviderInterface;
use HighPerApp\HighPer\Crypto\Exceptions\TokenException;
use ParagonIE\Paseto\Builder;
use ParagonIE\Paseto\Parser;
use ParagonIE\Paseto\Purpose;
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\AsymmetricPublicKey;
use ParagonIE\Paseto\Protocol\Version4;
use ParagonIE\Paseto\ProtocolCollection;

/**
 * PASETO Token Provider
 * 
 * Implements PASETO token creation and verification
 * More secure alternative to JWT with versioned protocols
 */
class PasetoProvider implements TokenProviderInterface
{
    private array $config;
    private SymmetricKey|AsymmetricSecretKey|AsymmetricPublicKey $key;
    private Purpose $purpose;
    
    public function __construct(array $config)
    {
        $this->config = $config;
        $this->validateConfig();
        $this->initializeKeys();
        $this->purpose = $this->config['purpose'] === 'local' ? Purpose::local() : Purpose::public();
    }
    
    public async function createToken(array $payload, int $expiresIn): string
    {
        try {
            $now = new \DateTime();
            $expiry = (clone $now)->add(new \DateInterval("PT{$expiresIn}S"));
            
            $builder = Builder::getLocal($this->key, new Version4())
                ->setIssuer($this->config['issuer'])
                ->setAudience($this->config['audience'])
                ->setIssuedAt($now)
                ->setNotBefore($now)
                ->setExpiration($expiry)
                ->setJti(bin2hex(random_bytes(16)));
            
            // Add custom claims
            foreach ($payload as $key => $value) {
                $builder->setClaim($key, $value);
            }
            
            return $builder->toString();
        } catch (\Exception $e) {
            throw new TokenException('Failed to create PASETO token: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public async function verifyToken(string $token): array
    {
        try {
            $parser = Parser::getLocal($this->key, ProtocolCollection::v4());
            $parsed = $parser->parse($token);
            
            // Verify expiration
            if ($parsed->getExpiration() && $parsed->getExpiration() < new \DateTime()) {
                throw new TokenException('Token has expired');
            }
            
            // Verify not before
            if ($parsed->getNotBefore() && $parsed->getNotBefore() > new \DateTime()) {
                throw new TokenException('Token not yet valid');
            }
            
            // Convert to array format
            $claims = [];
            foreach ($parsed->getClaims() as $key => $value) {
                $claims[$key] = $value;
            }
            
            // Add standard claims
            $claims['iss'] = $parsed->getIssuer();
            $claims['aud'] = $parsed->getAudience();
            $claims['iat'] = $parsed->getIssuedAt()?->getTimestamp();
            $claims['nbf'] = $parsed->getNotBefore()?->getTimestamp();
            $claims['exp'] = $parsed->getExpiration()?->getTimestamp();
            $claims['jti'] = $parsed->getJti();
            
            return $claims;
        } catch (\Exception $e) {
            throw new TokenException('Invalid PASETO token: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public async function getTokenInfo(string $token): array
    {
        try {
            // Parse without full verification to get token info
            $parts = explode('.', $token);
            if (count($parts) < 3) {
                throw new TokenException('Invalid PASETO format');
            }
            
            $header = $parts[0];
            $version = 'v4'; // Default, could be extracted from header
            
            return [
                'type' => 'PASETO',
                'version' => $version,
                'purpose' => $this->config['purpose'],
                'header' => $header,
            ];
        } catch (\Exception $e) {
            throw new TokenException('Failed to get PASETO token info: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public function supportsRefresh(): bool
    {
        return false; // PASETO doesn't support refresh by design (like JWT)
    }
    
    public async function refreshToken(string $refreshToken): array
    {
        throw new TokenException('PASETO does not support token refresh');
    }
    
    public function supportsRevocation(): bool
    {
        return false; // PASETO is stateless, cannot be revoked without external store
    }
    
    public async function revokeToken(string $token): bool
    {
        throw new TokenException('PASETO does not support token revocation');
    }
    
    public function getName(): string
    {
        return 'PASETO';
    }
    
    private function validateConfig(): void
    {
        if (!isset($this->config['purpose']) || !in_array($this->config['purpose'], ['local', 'public'])) {
            throw new TokenException('PASETO purpose must be either "local" or "public"');
        }
        
        if ($this->config['purpose'] === 'local' && empty($this->config['key'])) {
            throw new TokenException('PASETO local purpose requires a symmetric key');
        }
        
        if ($this->config['purpose'] === 'public' && (empty($this->config['private_key']) || empty($this->config['public_key']))) {
            throw new TokenException('PASETO public purpose requires both private and public keys');
        }
    }
    
    private function initializeKeys(): void
    {
        try {
            if ($this->config['purpose'] === 'local') {
                // For local (symmetric) encryption
                $keyMaterial = $this->config['key'];
                if (strlen($keyMaterial) < 32) {
                    // Generate key from provided material
                    $keyMaterial = hash('sha256', $keyMaterial, true);
                }
                $this->key = new SymmetricKey($keyMaterial);
            } else {
                // For public (asymmetric) signing
                $privateKey = $this->config['private_key'];
                if (is_string($privateKey)) {
                    $privateKey = sodium_hex2bin($privateKey);
                }
                $this->key = new AsymmetricSecretKey($privateKey);
            }
        } catch (\Exception $e) {
            throw new TokenException('Failed to initialize PASETO keys: ' . $e->getMessage(), 0, $e);
        }
    }
}
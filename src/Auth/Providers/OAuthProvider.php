<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Auth\Providers;

use HighPerApp\HighPer\Crypto\Auth\Contracts\TokenProviderInterface;
use HighPerApp\HighPer\Crypto\Exceptions\TokenException;
use Amp\Http\Client\HttpClientBuilder;
use Amp\Http\Client\Request;
use Amp\Http\Client\Response;
use League\OAuth2\Client\Provider\GenericProvider;
use League\OAuth2\Client\Token\AccessToken;

/**
 * OAuth Token Provider
 * 
 * Implements OAuth 2.0 token handling with support for various flows
 */
class OAuthProvider implements TokenProviderInterface
{
    private array $config;
    private GenericProvider $provider;
    private \Amp\Http\Client\HttpClient $httpClient;
    
    public function __construct(array $config)
    {
        $this->config = $config;
        $this->validateConfig();
        $this->initializeProvider();
        $this->httpClient = HttpClientBuilder::buildDefault();
    }
    
    public async function createToken(array $payload, int $expiresIn): string
    {
        // For OAuth, we typically don't create tokens directly
        // Instead, we redirect to authorization server
        throw new TokenException('OAuth tokens are created through authorization flow, not directly');
    }
    
    public async function verifyToken(string $token): array
    {
        try {
            // Use token introspection endpoint if available
            if (!empty($this->config['introspection_endpoint'])) {
                return await $this->introspectToken($token);
            }
            
            // Fallback to basic token validation
            return await $this->validateToken($token);
        } catch (\Exception $e) {
            throw new TokenException('Token verification failed: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public async function getTokenInfo(string $token): array
    {
        try {
            if (!empty($this->config['introspection_endpoint'])) {
                $info = await $this->introspectToken($token);
                return [
                    'type' => 'OAuth2',
                    'active' => $info['active'] ?? false,
                    'client_id' => $info['client_id'] ?? null,
                    'username' => $info['username'] ?? null,
                    'scope' => $info['scope'] ?? null,
                    'expires_at' => $info['exp'] ?? null,
                    'issued_at' => $info['iat'] ?? null,
                ];
            }
            
            return [
                'type' => 'OAuth2',
                'token' => substr($token, 0, 10) . '...',
            ];
        } catch (\Exception $e) {
            throw new TokenException('Failed to get OAuth token info: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public function supportsRefresh(): bool
    {
        return true; // OAuth supports refresh tokens
    }
    
    public async function refreshToken(string $refreshToken): array
    {
        try {
            $request = new Request($this->config['token_endpoint'], 'POST');
            $request->setHeader('Content-Type', 'application/x-www-form-urlencoded');
            $request->setHeader('Authorization', 'Basic ' . base64_encode($this->config['client_id'] . ':' . $this->config['client_secret']));
            
            $body = http_build_query([
                'grant_type' => 'refresh_token',
                'refresh_token' => $refreshToken,
            ]);
            
            $request->setBody($body);
            
            $response = await $this->httpClient->request($request);
            $responseBody = await $response->getBody()->buffer();
            $data = json_decode($responseBody, true);
            
            if ($response->getStatus() !== 200) {
                throw new TokenException('Token refresh failed: ' . ($data['error_description'] ?? 'Unknown error'));
            }
            
            return [
                'access_token' => $data['access_token'],
                'token_type' => $data['token_type'] ?? 'Bearer',
                'expires_in' => $data['expires_in'] ?? 3600,
                'refresh_token' => $data['refresh_token'] ?? $refreshToken,
                'scope' => $data['scope'] ?? null,
            ];
        } catch (\Exception $e) {
            throw new TokenException('Token refresh failed: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public function supportsRevocation(): bool
    {
        return !empty($this->config['revocation_endpoint']);
    }
    
    public async function revokeToken(string $token): bool
    {
        if (!$this->supportsRevocation()) {
            throw new TokenException('Token revocation not supported (no revocation endpoint configured)');
        }
        
        try {
            $request = new Request($this->config['revocation_endpoint'], 'POST');
            $request->setHeader('Content-Type', 'application/x-www-form-urlencoded');
            $request->setHeader('Authorization', 'Basic ' . base64_encode($this->config['client_id'] . ':' . $this->config['client_secret']));
            
            $body = http_build_query([
                'token' => $token,
                'token_type_hint' => 'access_token',
            ]);
            
            $request->setBody($body);
            
            $response = await $this->httpClient->request($request);
            
            return $response->getStatus() === 200;
        } catch (\Exception $e) {
            throw new TokenException('Token revocation failed: ' . $e->getMessage(), 0, $e);
        }
    }
    
    public function getName(): string
    {
        return 'OAuth2';
    }
    
    /**
     * Get authorization URL for OAuth flow
     */
    public function getAuthorizationUrl(array $options = []): string
    {
        $state = $options['state'] ?? bin2hex(random_bytes(16));
        
        $params = [
            'response_type' => 'code',
            'client_id' => $this->config['client_id'],
            'redirect_uri' => $this->config['redirect_uri'],
            'scope' => implode(' ', $this->config['scopes']),
            'state' => $state,
        ];
        
        // Add PKCE parameters if enabled
        if ($this->config['pkce_enabled']) {
            $codeVerifier = bin2hex(random_bytes(32));
            $codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');
            
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = 'S256';
        }
        
        return $this->config['authorization_endpoint'] . '?' . http_build_query($params);
    }
    
    /**
     * Exchange authorization code for access token
     */
    public async function exchangeCodeForToken(string $code, string $state = null): array
    {
        try {
            $request = new Request($this->config['token_endpoint'], 'POST');
            $request->setHeader('Content-Type', 'application/x-www-form-urlencoded');
            $request->setHeader('Authorization', 'Basic ' . base64_encode($this->config['client_id'] . ':' . $this->config['client_secret']));
            
            $body = http_build_query([
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $this->config['redirect_uri'],
                'client_id' => $this->config['client_id'],
            ]);
            
            $request->setBody($body);
            
            $response = await $this->httpClient->request($request);
            $responseBody = await $response->getBody()->buffer();
            $data = json_decode($responseBody, true);
            
            if ($response->getStatus() !== 200) {
                throw new TokenException('Token exchange failed: ' . ($data['error_description'] ?? 'Unknown error'));
            }
            
            return [
                'access_token' => $data['access_token'],
                'token_type' => $data['token_type'] ?? 'Bearer',
                'expires_in' => $data['expires_in'] ?? 3600,
                'refresh_token' => $data['refresh_token'] ?? null,
                'scope' => $data['scope'] ?? null,
            ];
        } catch (\Exception $e) {
            throw new TokenException('Code exchange failed: ' . $e->getMessage(), 0, $e);
        }
    }
    
    private function validateConfig(): void
    {
        $required = ['client_id', 'client_secret', 'authorization_endpoint', 'token_endpoint'];
        
        foreach ($required as $field) {
            if (empty($this->config[$field])) {
                throw new TokenException("OAuth configuration missing required field: {$field}");
            }
        }
    }
    
    private function initializeProvider(): void
    {
        $this->provider = new GenericProvider([
            'clientId' => $this->config['client_id'],
            'clientSecret' => $this->config['client_secret'],
            'redirectUri' => $this->config['redirect_uri'],
            'urlAuthorize' => $this->config['authorization_endpoint'],
            'urlAccessToken' => $this->config['token_endpoint'],
            'urlResourceOwnerDetails' => $this->config['resource_endpoint'] ?? '',
        ]);
    }
    
    private async function introspectToken(string $token): array
    {
        $request = new Request($this->config['introspection_endpoint'], 'POST');
        $request->setHeader('Content-Type', 'application/x-www-form-urlencoded');
        $request->setHeader('Authorization', 'Basic ' . base64_encode($this->config['client_id'] . ':' . $this->config['client_secret']));
        
        $body = http_build_query(['token' => $token]);
        $request->setBody($body);
        
        $response = await $this->httpClient->request($request);
        $responseBody = await $response->getBody()->buffer();
        $data = json_decode($responseBody, true);
        
        if ($response->getStatus() !== 200) {
            throw new TokenException('Token introspection failed');
        }
        
        if (!($data['active'] ?? false)) {
            throw new TokenException('Token is not active');
        }
        
        return $data;
    }
    
    private async function validateToken(string $token): array
    {
        // Basic token validation - just check if it's not empty
        if (empty($token)) {
            throw new TokenException('Empty token');
        }
        
        return [
            'active' => true,
            'token' => $token,
        ];
    }
}
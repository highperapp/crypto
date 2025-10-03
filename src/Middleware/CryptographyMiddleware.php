<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Middleware;

use HighPerApp\HighPer\Crypto\Core\CryptographyManager;
use HighPerApp\HighPer\Crypto\Contracts\ConfigurationInterface;
use HighPerApp\HighPer\Crypto\Exceptions\CryptographyException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * OWASP A02: Cryptographic Failures Protection Middleware
 * 
 * Enterprise-grade cryptographic middleware with:
 * - TLS/SSL enforcement and validation
 * - Certificate pinning and validation
 * - Cryptographic header validation
 * - Secure cookie encryption
 * - Request/response encryption
 * - FIPS 140-2 compliance checking
 * - Performance monitoring and audit logging
 */
class CryptographyMiddleware implements MiddlewareInterface
{
    private CryptographyManager $cryptoManager;
    private ConfigurationInterface $config;
    private LoggerInterface $logger;
    private array $stats = [];
    private array $securityHeaders = [];

    public function __construct(
        CryptographyManager $cryptoManager,
        ConfigurationInterface $config,
        ?LoggerInterface $logger = null
    ) {
        $this->cryptoManager = $cryptoManager;
        $this->config = $config;
        $this->logger = $logger ?? new NullLogger();
        $this->initializeStats();
        $this->initializeSecurityHeaders();
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $startTime = microtime(true);
        $this->stats['total_requests']++;

        try {
            // Validate cryptographic requirements
            $cryptoViolations = $this->cryptoManager->validateCryptography($request);
            
            if (!empty($cryptoViolations)) {
                $this->stats['crypto_violations']++;
                return $this->createCryptoViolationResponse($cryptoViolations, $request);
            }

            // Decrypt request data if needed
            $request = $this->decryptRequestData($request);

            // Process request
            $response = $handler->handle($request);

            // Apply security headers
            $response = $this->applySecurityHeaders($response);

            // Encrypt response data if needed
            $response = $this->encryptResponseData($response, $request);

            $this->stats['successful_requests']++;
            return $response;

        } catch (\Throwable $e) {
            $this->stats['crypto_errors']++;
            $this->logger->error('Cryptography middleware error', [
                'error' => $e->getMessage(),
                'uri' => $request->getUri()->getPath(),
                'method' => $request->getMethod(),
                'trace' => $e->getTraceAsString()
            ]);

            if ($this->config->get('fail_on_crypto_error', true)) {
                return $this->createErrorResponse('Cryptographic operation failed', 500);
            }

            return $handler->handle($request);
        } finally {
            $this->updatePerformanceStats(microtime(true) - $startTime);
        }
    }

    /**
     * Decrypt request data if encryption headers are present
     */
    private function decryptRequestData(ServerRequestInterface $request): ServerRequestInterface
    {
        $encryptionHeader = $request->getHeaderLine('X-Request-Encrypted');
        if (empty($encryptionHeader)) {
            return $request;
        }

        try {
            $this->stats['request_decryptions']++;
            
            // Get encryption metadata
            $encryptionData = json_decode($encryptionHeader, true);
            if (!$encryptionData) {
                throw new CryptographyException('Invalid encryption metadata');
            }

            // Decrypt request body
            $body = $request->getBody();
            $body->rewind();
            $encryptedContent = $body->getContents();

            if (!empty($encryptedContent)) {
                $decryptedContent = $this->cryptoManager->decrypt([
                    'data' => $encryptedContent,
                    'algorithm' => $encryptionData['algorithm'] ?? 'AES-256-GCM',
                    'iv' => $encryptionData['iv'] ?? '',
                    'tag' => $encryptionData['tag'] ?? ''
                ]);

                // Create new request with decrypted body
                $stream = fopen('php://temp', 'r+');
                fwrite($stream, $decryptedContent);
                rewind($stream);
                
                $request = $request->withBody(new \Laminas\Diactoros\Stream($stream));
                
                // Parse decrypted JSON if applicable
                $contentType = $request->getHeaderLine('Content-Type');
                if (str_contains($contentType, 'application/json')) {
                    $parsedBody = json_decode($decryptedContent, true);
                    if ($parsedBody !== null) {
                        $request = $request->withParsedBody($parsedBody);
                    }
                }

                $this->logger->debug('Request data decrypted successfully', [
                    'algorithm' => $encryptionData['algorithm'] ?? 'unknown',
                    'content_length' => strlen($decryptedContent)
                ]);
            }

            return $request;

        } catch (\Throwable $e) {
            $this->stats['decryption_failures']++;
            $this->logger->error('Request decryption failed', [
                'error' => $e->getMessage(),
                'uri' => $request->getUri()->getPath()
            ]);
            throw new CryptographyException('Failed to decrypt request data: ' . $e->getMessage());
        }
    }

    /**
     * Encrypt response data if requested
     */
    private function encryptResponseData(ResponseInterface $response, ServerRequestInterface $request): ResponseInterface
    {
        $encryptResponse = $request->getHeaderLine('X-Response-Encrypt');
        if (empty($encryptResponse) || $encryptResponse !== 'true') {
            return $response;
        }

        try {
            $this->stats['response_encryptions']++;

            $body = $response->getBody();
            $body->rewind();
            $content = $body->getContents();

            if (!empty($content)) {
                $encrypted = $this->cryptoManager->encrypt($content);

                // Create new response with encrypted body
                $stream = fopen('php://temp', 'r+');
                fwrite($stream, $encrypted['data']);
                rewind($stream);
                
                $response = $response->withBody(new \Laminas\Diactoros\Stream($stream));

                // Add encryption metadata header
                $encryptionMetadata = [
                    'algorithm' => $encrypted['algorithm'],
                    'iv' => $encrypted['iv'],
                    'tag' => $encrypted['tag'],
                    'timestamp' => $encrypted['timestamp']
                ];

                $response = $response->withHeader('X-Response-Encrypted', json_encode($encryptionMetadata));
                $response = $response->withHeader('Content-Type', 'application/octet-stream');

                $this->logger->debug('Response data encrypted successfully', [
                    'algorithm' => $encrypted['algorithm'],
                    'original_length' => strlen($content),
                    'encrypted_length' => strlen($encrypted['data'])
                ]);
            }

            return $response;

        } catch (\Throwable $e) {
            $this->stats['encryption_failures']++;
            $this->logger->error('Response encryption failed', [
                'error' => $e->getMessage(),
                'uri' => $request->getUri()->getPath()
            ]);
            
            // Return original response if encryption fails
            return $response;
        }
    }

    /**
     * Apply security headers for cryptographic protection
     */
    private function applySecurityHeaders(ResponseInterface $response): ResponseInterface
    {
        foreach ($this->securityHeaders as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        // Add dynamic security headers
        $response = $response->withHeader('X-Crypto-Engine', $this->getCryptoEngineInfo());
        $response = $response->withHeader('X-Security-Policy', 'crypto-enforced');

        if ($this->config->get('enforce_tls', true)) {
            $hstsMaxAge = $this->config->get('hsts_max_age', 31536000);
            $response = $response->withHeader(
                'Strict-Transport-Security', 
                "max-age={$hstsMaxAge}; includeSubDomains; preload"
            );
        }

        return $response;
    }

    /**
     * Create cryptographic violation response
     */
    private function createCryptoViolationResponse(array $violations, ServerRequestInterface $request): ResponseInterface
    {
        $responseData = [
            'error' => 'Cryptographic security violation',
            'message' => 'Request failed cryptographic security checks',
            'violations' => $violations,
            'timestamp' => date('c'),
            'request_id' => $this->generateRequestId(),
            'compliance' => [
                'owasp' => 'A02',
                'fips_required' => $this->config->get('require_fips_compliance', false)
            ]
        ];

        // Log security violation
        $this->logger->warning('Cryptographic security violation', [
            'violations' => $violations,
            'ip' => $this->getClientIp($request),
            'user_agent' => $request->getHeaderLine('User-Agent'),
            'uri' => $request->getUri()->getPath(),
            'severity' => $this->calculateViolationSeverity($violations)
        ]);

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, 426); // 426 Upgrade Required
        $response = $response->withHeader('X-Security-Violation', 'cryptographic-failure');
        
        return $this->applySecurityHeaders($response);
    }

    /**
     * Create generic error response
     */
    private function createErrorResponse(string $message, int $statusCode = 500): ResponseInterface
    {
        $responseData = [
            'error' => 'Cryptographic operation failed',
            'message' => $message,
            'timestamp' => date('c'),
            'request_id' => $this->generateRequestId()
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, $statusCode);
        return $this->applySecurityHeaders($response);
    }

    /**
     * Initialize statistics tracking
     */
    private function initializeStats(): void
    {
        $this->stats = [
            'total_requests' => 0,
            'successful_requests' => 0,
            'crypto_violations' => 0,
            'crypto_errors' => 0,
            'request_decryptions' => 0,
            'response_encryptions' => 0,
            'decryption_failures' => 0,
            'encryption_failures' => 0,
            'performance_metrics' => [
                'total_time' => 0,
                'average_time' => 0,
                'max_time' => 0,
                'min_time' => PHP_FLOAT_MAX
            ]
        ];
    }

    /**
     * Initialize security headers
     */
    private function initializeSecurityHeaders(): void
    {
        $this->securityHeaders = [
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'X-XSS-Protection' => '1; mode=block',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Content-Security-Policy' => "default-src 'self'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'",
            'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
            'X-Permitted-Cross-Domain-Policies' => 'none'
        ];

        // Add certificate pinning if configured
        if ($this->config->get('certificate_pinning', false)) {
            $pins = $this->config->get('certificate_pins', []);
            if (!empty($pins)) {
                $pinHeader = implode('; ', array_map(fn($pin) => "pin-sha256=\"{$pin}\"", $pins));
                $this->securityHeaders['Public-Key-Pins'] = $pinHeader . '; max-age=5184000; includeSubDomains';
            }
        }
    }

    /**
     * Update performance statistics
     */
    private function updatePerformanceStats(float $executionTime): void
    {
        $this->stats['performance_metrics']['total_time'] += $executionTime;
        $this->stats['performance_metrics']['average_time'] = 
            $this->stats['performance_metrics']['total_time'] / $this->stats['total_requests'];
        
        if ($executionTime > $this->stats['performance_metrics']['max_time']) {
            $this->stats['performance_metrics']['max_time'] = $executionTime;
        }
        
        if ($executionTime < $this->stats['performance_metrics']['min_time']) {
            $this->stats['performance_metrics']['min_time'] = $executionTime;
        }
    }

    /**
     * Get client IP address
     */
    private function getClientIp(ServerRequestInterface $request): string
    {
        $headers = ['X-Forwarded-For', 'X-Real-IP', 'X-Client-IP'];
        
        foreach ($headers as $header) {
            $ip = $request->getHeaderLine($header);
            if (!empty($ip)) {
                return explode(',', $ip)[0];
            }
        }
        
        return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    }

    /**
     * Calculate violation severity
     */
    private function calculateViolationSeverity(array $violations): string
    {
        $criticalTerms = ['TLS', 'certificate', 'cipher', 'protocol'];
        
        foreach ($violations as $violation) {
            foreach ($criticalTerms as $term) {
                if (str_contains(strtolower($violation), strtolower($term))) {
                    return 'critical';
                }
            }
        }
        
        return count($violations) > 2 ? 'high' : 'medium';
    }

    /**
     * Generate unique request ID
     */
    private function generateRequestId(): string
    {
        return 'crypto_' . bin2hex(random_bytes(8));
    }

    /**
     * Get crypto engine information
     */
    private function getCryptoEngineInfo(): string
    {
        try {
            $health = $this->cryptoManager->getHealth();
            return json_encode([
                'algorithm' => $health['algorithm'] ?? 'unknown',
                'fips_mode' => $health['fips_compliance'] ?? false,
                'tls_version' => $health['min_tls_version'] ?? 'unknown'
            ]);
        } catch (\Throwable $e) {
            return json_encode(['status' => 'error']);
        }
    }

    /**
     * Get middleware statistics
     */
    public function getStats(): array
    {
        return $this->stats;
    }

    /**
     * Get middleware health status
     */
    public function getHealth(): array
    {
        $successRate = $this->stats['total_requests'] > 0 
            ? ($this->stats['successful_requests'] / $this->stats['total_requests']) * 100 
            : 0;

        return [
            'status' => 'active',
            'total_requests' => $this->stats['total_requests'],
            'success_rate' => round($successRate, 2),
            'crypto_violations' => $this->stats['crypto_violations'],
            'average_response_time' => round($this->stats['performance_metrics']['average_time'] * 1000, 2),
            'encryption_operations' => $this->stats['request_decryptions'] + $this->stats['response_encryptions'],
            'crypto_manager_health' => $this->cryptoManager->getHealth()
        ];
    }

    /**
     * Enable/disable request encryption validation
     */
    public function setEncryptionValidation(bool $enabled): void
    {
        $this->config->set('validate_request_encryption', $enabled);
    }

    /**
     * Add custom security header
     */
    public function addSecurityHeader(string $name, string $value): void
    {
        $this->securityHeaders[$name] = $value;
        
        $this->logger->debug('Security header added', [
            'header' => $name,
            'value' => $value
        ]);
    }

    /**
     * Remove security header
     */
    public function removeSecurityHeader(string $name): void
    {
        unset($this->securityHeaders[$name]);
        
        $this->logger->debug('Security header removed', [
            'header' => $name
        ]);
    }
}
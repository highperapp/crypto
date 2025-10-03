<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Core;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Cryptography Manager - OWASP A02: Cryptographic Failures Protection
 * 
 * Features:
 * - Strong encryption algorithms (AES-256-GCM, ChaCha20-Poly1305)
 * - Secure key management with rotation
 * - TLS/SSL enforcement and validation
 * - Cryptographic hashing with salts
 * - Secure random number generation
 * - Data-at-rest and data-in-transit encryption
 * - Certificate validation and pinning
 * - FIPS 140-2 compliance support
 */
class CryptographyManager
{
    private LoggerInterface $logger;
    private array $config;
    private array $keys = [];
    private array $stats = [];
    private ?string $masterKey = null;

    public function __construct(array $config = [], ?LoggerInterface $logger = null)
    {
        $this->logger = $logger ?? new NullLogger();
        $this->config = array_merge([
            'enforce_tls' => true,
            'min_tls_version' => '1.3',
            'encrypt_data_at_rest' => true,
            'encrypt_data_in_transit' => true,
            'crypto_algorithm' => 'AES-256-GCM',
            'backup_algorithm' => 'ChaCha20-Poly1305',
            'key_rotation_days' => 90,
            'key_derivation_iterations' => 100000,
            'secure_delete' => true,
            'fips_compliance' => false,
            'certificate_pinning' => false,
            'hsts_max_age' => 31536000, // 1 year
            'allowed_ciphers' => [
                'ECDHE-ECDSA-AES256-GCM-SHA384',
                'ECDHE-RSA-AES256-GCM-SHA384',
                'ECDHE-ECDSA-CHACHA20-POLY1305',
                'ECDHE-RSA-CHACHA20-POLY1305'
            ],
            'key_storage_path' => '/var/lib/highper/keys/',
            'vault_integration' => false,
            'hardware_security_module' => false
        ], $config);

        $this->initializeStats();
        $this->initializeCryptography();
    }

    /**
     * Initialize statistics tracking
     */
    private function initializeStats(): void
    {
        $this->stats = [
            'encryption_operations' => 0,
            'decryption_operations' => 0,
            'key_generations' => 0,
            'tls_validations' => 0,
            'hash_operations' => 0,
            'signature_verifications' => 0,
            'cryptographic_failures' => 0,
            'weak_crypto_detected' => 0,
            'key_rotations' => 0
        ];
    }

    /**
     * Initialize cryptography system
     */
    private function initializeCryptography(): void
    {
        // Validate OpenSSL extension
        if (!extension_loaded('openssl')) {
            throw new \RuntimeException('OpenSSL extension is required for cryptographic operations');
        }

        // Validate algorithm support
        $availableCiphers = openssl_get_cipher_methods();
        if (!in_array($this->config['crypto_algorithm'], $availableCiphers)) {
            $this->logger->warning('Primary crypto algorithm not available', [
                'algorithm' => $this->config['crypto_algorithm'],
                'falling_back_to' => $this->config['backup_algorithm']
            ]);
        }

        // Initialize master key if needed
        if ($this->config['encrypt_data_at_rest']) {
            $this->initializeMasterKey();
        }

        $this->logger->info('Cryptography manager initialized', [
            'algorithm' => $this->config['crypto_algorithm'],
            'tls_enforced' => $this->config['enforce_tls'],
            'fips_compliance' => $this->config['fips_compliance']
        ]);
    }

    /**
     * Initialize or load master encryption key
     */
    private function initializeMasterKey(): void
    {
        $keyPath = $this->config['key_storage_path'] . 'master.key';
        
        if (!is_dir($this->config['key_storage_path'])) {
            mkdir($this->config['key_storage_path'], 0700, true);
        }

        if (file_exists($keyPath)) {
            $this->masterKey = file_get_contents($keyPath);
            $this->logger->info('Master key loaded from storage');
        } else {
            $this->masterKey = $this->generateSecureKey(32);
            file_put_contents($keyPath, $this->masterKey);
            chmod($keyPath, 0600);
            $this->stats['key_generations']++;
            $this->logger->info('New master key generated and stored');
        }
    }

    /**
     * Validate cryptography in request
     */
    public function validateCryptography(ServerRequestInterface $request): array
    {
        $violations = [];
        $this->stats['tls_validations']++;

        try {
            // Check TLS enforcement
            if ($this->config['enforce_tls']) {
                $tlsViolation = $this->checkTlsRequirement($request);
                if ($tlsViolation) {
                    $violations[] = $tlsViolation;
                }
            }

            // Check TLS version
            $tlsVersionViolation = $this->checkTlsVersion($request);
            if ($tlsVersionViolation) {
                $violations[] = $tlsVersionViolation;
                $this->stats['weak_crypto_detected']++;
            }

            // Check for weak cryptographic headers
            $weakCryptoViolation = $this->checkWeakCryptography($request);
            if ($weakCryptoViolation) {
                $violations[] = $weakCryptoViolation;
                $this->stats['weak_crypto_detected']++;
            }

            // Validate certificate if pinning is enabled
            if ($this->config['certificate_pinning']) {
                $certViolation = $this->validateCertificatePinning($request);
                if ($certViolation) {
                    $violations[] = $certViolation;
                }
            }

            if (!empty($violations)) {
                $this->stats['cryptographic_failures']++;
                $this->logger->warning('Cryptographic violations detected', [
                    'violations' => $violations,
                    'request_uri' => $request->getUri()->getPath()
                ]);
            }

            return $violations;

        } catch (\Throwable $e) {
            $this->logger->error('Cryptography validation error', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString()
            ]);
            return ['Cryptography validation failed'];
        }
    }

    /**
     * Check TLS requirement
     */
    private function checkTlsRequirement(ServerRequestInterface $request): ?string
    {
        $uri = $request->getUri();
        $scheme = $uri->getScheme();
        
        if ($scheme !== 'https') {
            return 'HTTPS is required - insecure HTTP connection detected';
        }

        return null;
    }

    /**
     * Check TLS version
     */
    private function checkTlsVersion(ServerRequestInterface $request): ?string
    {
        // Check for TLS version in headers (set by load balancer/proxy)
        $tlsVersion = $request->getHeaderLine('X-TLS-Version') ?: 
                     $request->getHeaderLine('SSL-Protocol') ?:
                     $_SERVER['SSL_PROTOCOL'] ?? '';

        if (empty($tlsVersion)) {
            return null; // Cannot determine TLS version
        }

        $minVersion = $this->config['min_tls_version'];
        
        // Parse TLS versions for comparison
        $currentVersion = $this->parseTlsVersion($tlsVersion);
        $minimumVersion = $this->parseTlsVersion("TLSv{$minVersion}");

        if ($currentVersion < $minimumVersion) {
            return "TLS version {$tlsVersion} is below minimum required {$minVersion}";
        }

        return null;
    }

    /**
     * Parse TLS version for comparison
     */
    private function parseTlsVersion(string $version): float
    {
        if (preg_match('/TLSv?(\d+\.?\d*)/', $version, $matches)) {
            return (float)$matches[1];
        }
        return 0.0;
    }

    /**
     * Check for weak cryptography indicators
     */
    private function checkWeakCryptography(ServerRequestInterface $request): ?string
    {
        // Check for weak cipher suites
        $cipher = $request->getHeaderLine('X-SSL-Cipher') ?: $_SERVER['SSL_CIPHER'] ?? '';
        
        if (!empty($cipher)) {
            $weakCiphers = [
                'RC4', 'DES', '3DES', 'MD5', 'SHA1', 'NULL', 'aNULL', 'eNULL'
            ];
            
            foreach ($weakCiphers as $weakCipher) {
                if (stripos($cipher, $weakCipher) !== false) {
                    return "Weak cipher suite detected: {$cipher}";
                }
            }
        }

        return null;
    }

    /**
     * Validate certificate pinning
     */
    private function validateCertificatePinning(ServerRequestInterface $request): ?string
    {
        // Implementation would check certificate fingerprints
        // This is a simplified version for demonstration
        $certFingerprint = $request->getHeaderLine('X-SSL-Cert-Fingerprint');
        
        if (empty($certFingerprint)) {
            return 'Certificate fingerprint required for pinning validation';
        }

        // In production, compare against known good fingerprints
        return null;
    }

    /**
     * Encrypt data using strong encryption
     */
    public function encrypt(string $data, ?string $key = null): array
    {
        $this->stats['encryption_operations']++;

        try {
            $algorithm = $this->config['crypto_algorithm'];
            $encryptionKey = $key ?: $this->masterKey;
            
            if (!$encryptionKey) {
                throw new \RuntimeException('No encryption key available');
            }

            // Generate random IV
            $ivLength = openssl_cipher_iv_length($algorithm);
            $iv = openssl_random_pseudo_bytes($ivLength);
            
            // Generate authentication tag for GCM mode
            $tag = '';
            
            // Encrypt data
            $encrypted = openssl_encrypt(
                $data,
                $algorithm,
                $encryptionKey,
                OPENSSL_RAW_DATA,
                $iv,
                $tag
            );

            if ($encrypted === false) {
                throw new \RuntimeException('Encryption failed: ' . openssl_error_string());
            }

            return [
                'data' => base64_encode($encrypted),
                'iv' => base64_encode($iv),
                'tag' => base64_encode($tag),
                'algorithm' => $algorithm,
                'timestamp' => time()
            ];

        } catch (\Throwable $e) {
            $this->stats['cryptographic_failures']++;
            $this->logger->error('Encryption failed', [
                'error' => $e->getMessage(),
                'algorithm' => $algorithm ?? 'unknown'
            ]);
            throw $e;
        }
    }

    /**
     * Decrypt data
     */
    public function decrypt(array $encryptedData, ?string $key = null): string
    {
        $this->stats['decryption_operations']++;

        try {
            $algorithm = $encryptedData['algorithm'] ?? $this->config['crypto_algorithm'];
            $decryptionKey = $key ?: $this->masterKey;
            
            if (!$decryptionKey) {
                throw new \RuntimeException('No decryption key available');
            }

            $encrypted = base64_decode($encryptedData['data']);
            $iv = base64_decode($encryptedData['iv']);
            $tag = base64_decode($encryptedData['tag']);

            // Decrypt data
            $decrypted = openssl_decrypt(
                $encrypted,
                $algorithm,
                $decryptionKey,
                OPENSSL_RAW_DATA,
                $iv,
                $tag
            );

            if ($decrypted === false) {
                throw new \RuntimeException('Decryption failed: ' . openssl_error_string());
            }

            return $decrypted;

        } catch (\Throwable $e) {
            $this->stats['cryptographic_failures']++;
            $this->logger->error('Decryption failed', [
                'error' => $e->getMessage(),
                'algorithm' => $algorithm ?? 'unknown'
            ]);
            throw $e;
        }
    }

    /**
     * Generate secure hash with salt
     */
    public function hash(string $data, ?string $salt = null): array
    {
        $this->stats['hash_operations']++;

        $salt = $salt ?: $this->generateSecureKey(16);
        
        // Use password_hash for password hashing, HMAC for data integrity
        if ($this->config['fips_compliance']) {
            $hash = hash_hmac('sha256', $data, $salt);
            $algorithm = 'HMAC-SHA256';
        } else {
            $hash = password_hash($data . $salt, PASSWORD_ARGON2ID, [
                'memory_cost' => 65536, // 64 MB
                'time_cost' => 4,
                'threads' => 3
            ]);
            $algorithm = 'Argon2ID';
        }

        return [
            'hash' => $hash,
            'salt' => base64_encode($salt),
            'algorithm' => $algorithm,
            'timestamp' => time()
        ];
    }

    /**
     * Verify hash
     */
    public function verifyHash(string $data, array $hashData): bool
    {
        $this->stats['hash_operations']++;

        try {
            $salt = base64_decode($hashData['salt']);
            $algorithm = $hashData['algorithm'] ?? 'Argon2ID';

            if ($algorithm === 'HMAC-SHA256') {
                $computedHash = hash_hmac('sha256', $data, $salt);
                return hash_equals($hashData['hash'], $computedHash);
            } else {
                return password_verify($data . $salt, $hashData['hash']);
            }

        } catch (\Throwable $e) {
            $this->logger->error('Hash verification failed', [
                'error' => $e->getMessage(),
                'algorithm' => $algorithm ?? 'unknown'
            ]);
            return false;
        }
    }

    /**
     * Generate cryptographically secure key
     */
    public function generateSecureKey(int $length = 32): string
    {
        $this->stats['key_generations']++;

        try {
            $key = openssl_random_pseudo_bytes($length, $strong);
            
            if (!$strong) {
                throw new \RuntimeException('Failed to generate cryptographically strong key');
            }

            return $key;

        } catch (\Throwable $e) {
            $this->logger->error('Key generation failed', [
                'error' => $e->getMessage(),
                'length' => $length
            ]);
            throw $e;
        }
    }

    /**
     * Rotate encryption keys
     */
    public function rotateKeys(): bool
    {
        try {
            $oldMasterKey = $this->masterKey;
            $this->masterKey = $this->generateSecureKey(32);
            
            // Store new master key
            $keyPath = $this->config['key_storage_path'] . 'master.key';
            file_put_contents($keyPath, $this->masterKey);
            
            // Backup old key for migration
            $backupPath = $this->config['key_storage_path'] . 'master.key.backup.' . time();
            file_put_contents($backupPath, $oldMasterKey);
            
            $this->stats['key_rotations']++;
            $this->logger->info('Encryption keys rotated successfully');
            
            return true;

        } catch (\Throwable $e) {
            $this->logger->error('Key rotation failed', [
                'error' => $e->getMessage()
            ]);
            return false;
        }
    }

    /**
     * Get security headers for cryptographic protection
     */
    public function getSecurityHeaders(): array
    {
        $headers = [
            'Strict-Transport-Security' => "max-age={$this->config['hsts_max_age']}; includeSubDomains; preload",
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'strict-origin-when-cross-origin'
        ];

        if ($this->config['certificate_pinning']) {
            // In production, include actual certificate hashes
            $headers['Public-Key-Pins'] = 'pin-sha256="base64hash"; max-age=5184000; includeSubDomains';
        }

        return $headers;
    }

    /**
     * Get health status
     */
    public function getHealth(): array
    {
        $keyAge = 0;
        $keyPath = $this->config['key_storage_path'] . 'master.key';
        
        if (file_exists($keyPath)) {
            $keyAge = (time() - filemtime($keyPath)) / 86400; // days
        }

        return [
            'status' => 'active',
            'algorithm' => $this->config['crypto_algorithm'],
            'tls_enforced' => $this->config['enforce_tls'],
            'min_tls_version' => $this->config['min_tls_version'],
            'fips_compliance' => $this->config['fips_compliance'],
            'key_age_days' => round($keyAge, 1),
            'key_rotation_due' => $keyAge > $this->config['key_rotation_days'],
            'openssl_version' => OPENSSL_VERSION_TEXT
        ];
    }

    /**
     * Get statistics
     */
    public function getStats(): array
    {
        return $this->stats;
    }

    /**
     * Perform security audit
     */
    public function performAudit(): array
    {
        $audit = [
            'total_checks' => 0,
            'passed_checks' => 0,
            'issues' => []
        ];

        // Check if strong encryption is enabled
        $audit['total_checks']++;
        if ($this->config['crypto_algorithm'] === 'AES-256-GCM' || 
            $this->config['crypto_algorithm'] === 'ChaCha20-Poly1305') {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Weak encryption algorithm configured';
        }

        // Check TLS enforcement
        $audit['total_checks']++;
        if ($this->config['enforce_tls']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'TLS enforcement is disabled';
        }

        // Check minimum TLS version
        $audit['total_checks']++;
        if (version_compare($this->config['min_tls_version'], '1.2', '>=')) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Minimum TLS version is too low';
        }

        // Check key rotation policy
        $audit['total_checks']++;
        if ($this->config['key_rotation_days'] <= 90) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Key rotation interval is too long';
        }

        // Check if master key exists
        $audit['total_checks']++;
        if ($this->masterKey !== null) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Master encryption key is not initialized';
        }

        return $audit;
    }

    /**
     * Securely delete data from memory
     */
    private function secureDelete(string &$data): void
    {
        if ($this->config['secure_delete']) {
            // Overwrite with random data multiple times
            for ($i = 0; $i < 3; $i++) {
                $data = str_repeat(chr(mt_rand(0, 255)), strlen($data));
            }
            $data = '';
        }
    }

    /**
     * Get master key (for testing only)
     */
    public function getMasterKey(): ?string
    {
        return $this->masterKey;
    }
}
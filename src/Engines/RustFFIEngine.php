<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Engines;

use HighPerApp\HighPer\Crypto\Contracts\CryptoEngineInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Rust FFI Crypto Engine
 * 
 * High-performance cryptographic operations using Rust FFI with:
 * - Curve25519 encryption/decryption and seal/unseal operations
 * - BLAKE3, SHA-2, Argon2 hashing algorithms
 * - AES-256-GCM and ChaCha20Poly1305 authenticated encryption
 * - Ed25519 digital signatures and X25519 key exchange
 * - Memory-safe operations with proper cleanup
 */
class RustFFIEngine implements CryptoEngineInterface
{
    private ?object $ffi = null;
    private array $config;
    private LoggerInterface $logger;
    private bool $available = false;
    private string $libraryPath;
    
    public function __construct(array $config = [], ?LoggerInterface $logger = null)
    {
        $this->config = array_merge([
            'library_path' => $this->detectLibraryPath(),
            'memory_limit' => 2 * 1024 * 1024, // 2MB
            'enable_debug' => false,
        ], $config);
        
        $this->logger = $logger ?? new NullLogger();
        $this->libraryPath = $this->config['library_path'];
        
        $this->initializeFFI();
    }
    
    private function detectLibraryPath(): string
    {
        // Check environment variable first
        if ($envPath = getenv('HIGHPER_CRYPTO_RUST_PATH')) {
            return $envPath;
        }
        
        $possible_paths = [
            // System installation paths
            '/usr/local/lib/libhighper_crypto.so',
            '/usr/lib/libhighper_crypto.so',
            '/opt/highper/lib/libhighper_crypto.so',
            
            // Package-local Rust build
            __DIR__ . '/../../rust/target/release/libhighper_crypto.so',
            
            // Framework-level Rust build (consolidated structure)
            dirname(__DIR__, 4) . '/highper/rust/target/release/libhighper_crypto.so',
            
            // Alternative framework paths
            dirname(__DIR__, 3) . '/rust/target/release/libhighper_crypto.so',
            
            // Legacy compatibility paths
            __DIR__ . '/../../../highper/rust/target/release/libhighper_crypto.so',
            
            // Development/test paths
            getcwd() . '/rust/target/release/libhighper_crypto.so',
            getcwd() . '/packages/highper-crypto/rust/target/release/libhighper_crypto.so'
        ];
        
        foreach ($possible_paths as $path) {
            if (file_exists($path)) {
                return $path;
            }
        }
        
        // Return default system path as fallback
        return '/usr/local/lib/libhighper_crypto.so';
    }
    
    private function initializeFFI(): void
    {
        try {
            if (!extension_loaded('ffi')) {
                $this->logger->warning('FFI extension not loaded');
                return;
            }
            
            if (!file_exists($this->libraryPath)) {
                $this->logger->warning('Rust crypto library not found', [
                    'path' => $this->libraryPath
                ]);
                return;
            }
            
            $header = $this->getCryptoFFIHeader();
            $this->ffi = \FFI::cdef($header, $this->libraryPath);
            $this->available = true;
            
            $this->logger->info('Rust FFI crypto engine initialized successfully', [
                'library_path' => $this->libraryPath
            ]);
            
        } catch (\Throwable $e) {
            $this->logger->error('Failed to initialize Rust FFI crypto engine', [
                'error' => $e->getMessage(),
                'library_path' => $this->libraryPath
            ]);
        }
    }
    
    private function getCryptoFFIHeader(): string
    {
        return '
            typedef struct {
                unsigned char* data;
                size_t len;
                bool success;
                char* error;
            } CryptoResult;
            
            typedef struct {
                unsigned char* public_key;
                unsigned char* private_key;
            } CryptoKeyPair;
            
            // Hash functions
            CryptoResult* crypto_sha256(const unsigned char* data, size_t len);
            CryptoResult* crypto_sha512(const unsigned char* data, size_t len);
            CryptoResult* crypto_blake3(const unsigned char* data, size_t len);
            
            // Password hashing
            CryptoResult* crypto_argon2_hash(const char* password, const unsigned char* salt, size_t salt_len);
            bool crypto_argon2_verify(const char* password, const char* hash);
            
            // Symmetric encryption
            CryptoResult* crypto_aes_encrypt(
                const unsigned char* key, size_t key_len,
                const unsigned char* data, size_t data_len,
                const unsigned char* aad, size_t aad_len
            );
            CryptoResult* crypto_aes_decrypt(
                const unsigned char* key, size_t key_len,
                const unsigned char* encrypted_data, size_t encrypted_len,
                const unsigned char* aad, size_t aad_len
            );
            
            CryptoResult* crypto_chacha20poly1305_encrypt(
                const unsigned char* key, size_t key_len,
                const unsigned char* data, size_t data_len,
                const unsigned char* aad, size_t aad_len
            );
            CryptoResult* crypto_chacha20poly1305_decrypt(
                const unsigned char* key, size_t key_len,
                const unsigned char* encrypted_data, size_t encrypted_len,
                const unsigned char* aad, size_t aad_len
            );
            
            // Digital signatures (Ed25519)
            CryptoKeyPair* crypto_ed25519_generate_keypair(void);
            CryptoResult* crypto_ed25519_sign(
                const unsigned char* private_key,
                const unsigned char* message, size_t message_len
            );
            bool crypto_ed25519_verify(
                const unsigned char* public_key,
                const unsigned char* signature,
                const unsigned char* message, size_t message_len
            );
            
            // Key exchange (X25519)
            CryptoKeyPair* crypto_x25519_generate_keypair(void);
            CryptoResult* crypto_x25519_shared_secret(
                const unsigned char* private_key,
                const unsigned char* public_key
            );
            
            // Curve25519 encryption/decryption (Halite-style)
            CryptoResult* crypto_curve25519_encrypt(
                const unsigned char* recipient_public_key,
                const unsigned char* sender_private_key,
                const unsigned char* message, size_t message_len
            );
            CryptoResult* crypto_curve25519_decrypt(
                const unsigned char* recipient_private_key,
                const unsigned char* sender_public_key,
                const unsigned char* encrypted_data, size_t encrypted_len
            );
            
            // Curve25519 seal/unseal operations
            CryptoResult* crypto_curve25519_seal(
                const unsigned char* recipient_public_key,
                const unsigned char* message, size_t message_len
            );
            CryptoResult* crypto_curve25519_unseal(
                const unsigned char* recipient_private_key,
                const unsigned char* recipient_public_key,
                const unsigned char* sealed_data, size_t sealed_len
            );
            
            // Utilities
            CryptoResult* crypto_random_bytes(size_t len);
            CryptoResult* crypto_derive_key(
                const unsigned char* input_key, size_t input_len,
                const unsigned char* salt, size_t salt_len,
                size_t output_len
            );
            
            // Memory management
            void free_crypto_result(CryptoResult* result);
            void free_crypto_keypair(CryptoKeyPair* keypair);
        ';
    }
    
    public function isAvailable(): bool
    {
        return $this->available && $this->ffi !== null;
    }
    
    public function getCapabilities(): array
    {
        return [
            'hashing' => ['sha256', 'sha512', 'blake3', 'argon2'],
            'symmetric_encryption' => ['aes-256-gcm', 'chacha20poly1305'],
            'asymmetric_encryption' => ['curve25519'],
            'digital_signatures' => ['ed25519'],
            'key_exchange' => ['x25519'],
            'advanced_features' => ['seal_unseal', 'key_derivation'],
            'memory_safe' => true,
        ];
    }
    
    // Hash functions
    public function sha256(string $data): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_sha256($data, strlen($data));
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("SHA256 failed: {$error}");
            }
            
            $hash = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return bin2hex($hash);
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI SHA256 failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('SHA256 operation failed: ' . $e->getMessage());
        }
    }
    
    public function blake3(string $data): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_blake3($data, strlen($data));
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("BLAKE3 failed: {$error}");
            }
            
            $hash = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return bin2hex($hash);
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI BLAKE3 failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('BLAKE3 operation failed: ' . $e->getMessage());
        }
    }
    
    // Password hashing
    public function argon2Hash(string $password, ?string $salt = null): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $salt = $salt ?? random_bytes(16);
            $result = $this->ffi->crypto_argon2_hash($password, $salt, strlen($salt));
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("Argon2 hash failed: {$error}");
            }
            
            $hash = \FFI::string($result->data);
            $this->ffi->free_crypto_result($result);
            
            return $hash;
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Argon2 hash failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Argon2 hash operation failed: ' . $e->getMessage());
        }
    }
    
    public function argon2Verify(string $password, string $hash): bool
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            return $this->ffi->crypto_argon2_verify($password, $hash);
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Argon2 verify failed', ['error' => $e->getMessage()]);
            return false;
        }
    }
    
    // Curve25519 encryption/decryption (like Halite)
    public function curve25519Encrypt(string $recipientPublicKey, string $senderPrivateKey, string $message): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_curve25519_encrypt(
                $recipientPublicKey,
                $senderPrivateKey,
                $message,
                strlen($message)
            );
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("Curve25519 encryption failed: {$error}");
            }
            
            $encrypted = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return base64_encode($encrypted);
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Curve25519 encrypt failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Curve25519 encryption failed: ' . $e->getMessage());
        }
    }
    
    public function curve25519Decrypt(string $recipientPrivateKey, string $senderPublicKey, string $encryptedMessage): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $encrypted = base64_decode($encryptedMessage);
            $result = $this->ffi->crypto_curve25519_decrypt(
                $recipientPrivateKey,
                $senderPublicKey,
                $encrypted,
                strlen($encrypted)
            );
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("Curve25519 decryption failed: {$error}");
            }
            
            $decrypted = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return $decrypted;
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Curve25519 decrypt failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Curve25519 decryption failed: ' . $e->getMessage());
        }
    }
    
    // Curve25519 seal/unseal operations (like Halite's seal)
    public function curve25519Seal(string $recipientPublicKey, string $message): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_curve25519_seal(
                $recipientPublicKey,
                $message,
                strlen($message)
            );
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("Curve25519 seal failed: {$error}");
            }
            
            $sealed = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return base64_encode($sealed);
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Curve25519 seal failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Curve25519 seal failed: ' . $e->getMessage());
        }
    }
    
    public function curve25519Unseal(string $recipientPrivateKey, string $recipientPublicKey, string $sealedMessage): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $sealed = base64_decode($sealedMessage);
            $result = $this->ffi->crypto_curve25519_unseal(
                $recipientPrivateKey,
                $recipientPublicKey,
                $sealed,
                strlen($sealed)
            );
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("Curve25519 unseal failed: {$error}");
            }
            
            $unsealed = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return $unsealed;
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Curve25519 unseal failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Curve25519 unseal failed: ' . $e->getMessage());
        }
    }
    
    // Key generation
    public function generateEd25519KeyPair(): array
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_ed25519_generate_keypair();
            
            if ($result === null) {
                throw new \RuntimeException('Failed to generate Ed25519 key pair');
            }
            
            $keypair = [
                'public_key' => base64_encode(\FFI::string($result->public_key, 32)),
                'private_key' => base64_encode(\FFI::string($result->private_key, 32))
            ];
            
            $this->ffi->free_crypto_keypair($result);
            
            return $keypair;
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI Ed25519 key generation failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Ed25519 key generation failed: ' . $e->getMessage());
        }
    }
    
    public function generateX25519KeyPair(): array
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_x25519_generate_keypair();
            
            if ($result === null) {
                throw new \RuntimeException('Failed to generate X25519 key pair');
            }
            
            $keypair = [
                'public_key' => base64_encode(\FFI::string($result->public_key, 32)),
                'private_key' => base64_encode(\FFI::string($result->private_key, 32))
            ];
            
            $this->ffi->free_crypto_keypair($result);
            
            return $keypair;
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI X25519 key generation failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('X25519 key generation failed: ' . $e->getMessage());
        }
    }
    
    public function randomBytes(int $length): string
    {
        if (!$this->isAvailable()) {
            throw new \RuntimeException('Rust FFI engine not available');
        }
        
        try {
            $result = $this->ffi->crypto_random_bytes($length);
            
            if ($result === null || !$result->success) {
                $error = $result ? \FFI::string($result->error) : 'Unknown error';
                throw new \RuntimeException("Random bytes generation failed: {$error}");
            }
            
            $bytes = \FFI::string($result->data, $result->len);
            $this->ffi->free_crypto_result($result);
            
            return $bytes;
            
        } catch (\Throwable $e) {
            $this->logger->error('Rust FFI random bytes failed', ['error' => $e->getMessage()]);
            throw new \RuntimeException('Random bytes generation failed: ' . $e->getMessage());
        }
    }
    
    public function benchmark(int $iterations = 1000): array
    {
        if (!$this->isAvailable()) {
            return ['error' => 'Engine not available'];
        }
        
        $data = str_repeat('Hello, World!', 100); // ~1.3KB
        $times = [
            'sha256' => [],
            'blake3' => [],
            'curve25519_encrypt' => [],
        ];
        
        // Benchmark hashing
        for ($i = 0; $i < $iterations; $i++) {
            $start = microtime(true);
            $this->sha256($data);
            $times['sha256'][] = (microtime(true) - $start) * 1000;
            
            $start = microtime(true);
            $this->blake3($data);
            $times['blake3'][] = (microtime(true) - $start) * 1000;
        }
        
        // Benchmark encryption
        $keypair = $this->generateX25519KeyPair();
        for ($i = 0; $i < min($iterations, 100); $i++) { // Fewer iterations for expensive operations
            $start = microtime(true);
            $this->curve25519Seal($keypair['public_key'], $data);
            $times['curve25519_encrypt'][] = (microtime(true) - $start) * 1000;
        }
        
        $results = [];
        foreach ($times as $operation => $opTimes) {
            if (!empty($opTimes)) {
                $results[$operation] = [
                    'avg_time_ms' => array_sum($opTimes) / count($opTimes),
                    'min_time_ms' => min($opTimes),
                    'max_time_ms' => max($opTimes),
                    'operations_per_sec' => 1000 / (array_sum($opTimes) / count($opTimes)),
                    'iterations' => count($opTimes),
                ];
            }
        }
        
        return [
            'engine' => 'rust_ffi',
            'operations' => $results,
            'memory_usage_mb' => memory_get_usage(true) / 1024 / 1024,
        ];
    }
    
    public function __destruct()
    {
        $this->ffi = null;
    }
}
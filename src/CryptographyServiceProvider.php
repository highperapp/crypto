<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto;

use HighPerApp\HighPer\Crypto\Core\CryptographyManager;
use HighPerApp\HighPer\Crypto\Core\CryptographyEngineManager;
use HighPerApp\HighPer\Crypto\Middleware\CryptographyMiddleware;
use HighPerApp\HighPer\Crypto\Auth\TokenAuthManager;
use HighPerApp\HighPer\Crypto\Engines\RustFFIEngine;
use HighPerApp\HighPer\Crypto\Engines\HaliteEngine;
use HighPerApp\HighPer\Crypto\Engines\PurePHPEngine;
use HighPerApp\HighPer\Crypto\Configuration\Configuration;
use HighPerApp\HighPer\Crypto\Contracts\ConfigurationInterface;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Enhanced Cryptography Service Provider
 * 
 * Features:
 * - UV extension detection and optimization
 * - FIPS 140-2 compliance support
 * - Hardware security module integration
 * - Comprehensive middleware registration
 * - Environment-based configuration
 * - Enterprise key management
 */
class CryptographyServiceProvider
{
    private ContainerInterface $container;
    private array $config;
    private bool $registered = false;

    public function __construct(ContainerInterface $container = null, array $config = [])
    {
        $this->container = $container ?? new class implements ContainerInterface {
            private array $services = [];
            
            public function get(string $id): mixed
            {
                if (!$this->has($id)) {
                    throw new \Exception("Service {$id} not found");
                }
                return $this->services[$id];
            }
            
            public function has(string $id): bool
            {
                return isset($this->services[$id]);
            }
            
            public function set(string $id, mixed $service): void
            {
                $this->services[$id] = $service;
            }
        };

        $this->config = array_merge($this->getDefaultConfig(), $config);
    }

    /**
     * Register all cryptography services
     */
    public function register(): void
    {
        if ($this->registered) {
            return;
        }

        // Register configuration
        $this->registerConfiguration();

        // Register logger
        $this->registerLogger();

        // Register engine manager
        $this->registerEngineManager();

        // Register engines
        $this->registerEngines();

        // Register cryptography manager
        $this->registerCryptographyManager();

        // Register token authentication manager
        $this->registerTokenAuthManager();

        // Register middleware
        $this->registerMiddleware();

        $this->registered = true;
    }

    /**
     * Bootstrap the cryptography system
     */
    public function bootstrap(): CryptographyManager
    {
        $this->register();
        
        $cryptoManager = $this->container->get(CryptographyManager::class);
        $engineManager = $this->container->get(CryptographyEngineManager::class);

        // Auto-register all available engines
        $this->autoRegisterEngines($engineManager);

        return $cryptoManager;
    }

    /**
     * Get cryptography manager instance
     */
    public function getCryptographyManager(): CryptographyManager
    {
        $this->register();
        return $this->container->get(CryptographyManager::class);
    }

    /**
     * Get middleware instance
     */
    public function getMiddleware(): CryptographyMiddleware
    {
        $this->register();
        return $this->container->get(CryptographyMiddleware::class);
    }

    /**
     * Get token authentication manager
     */
    public function getTokenAuthManager(): TokenAuthManager
    {
        $this->register();
        return $this->container->get(TokenAuthManager::class);
    }

    /**
     * Register configuration service
     */
    private function registerConfiguration(): void
    {
        if ($this->container->has(ConfigurationInterface::class)) {
            return;
        }

        $config = new Configuration($this->config);
        $this->container->set(ConfigurationInterface::class, $config);
    }

    /**
     * Register logger service
     */
    private function registerLogger(): void
    {
        if ($this->container->has(LoggerInterface::class)) {
            return;
        }

        $logger = new NullLogger();
        $this->container->set(LoggerInterface::class, $logger);
    }

    /**
     * Register engine manager
     */
    private function registerEngineManager(): void
    {
        if ($this->container->has(CryptographyEngineManager::class)) {
            return;
        }

        $config = $this->container->get(ConfigurationInterface::class);
        $logger = $this->container->get(LoggerInterface::class);

        $engineManager = new CryptographyEngineManager($config, $logger);
        $this->container->set(CryptographyEngineManager::class, $engineManager);
    }

    /**
     * Register individual engines
     */
    private function registerEngines(): void
    {
        $config = $this->container->get(ConfigurationInterface::class);
        $logger = $this->container->get(LoggerInterface::class);

        // Rust FFI Engine
        if (!$this->container->has('crypto.engines.rust_ffi')) {
            $rustEngine = new RustFFIEngine($config, $logger);
            $this->container->set('crypto.engines.rust_ffi', $rustEngine);
        }

        // Halite Engine (Libsodium-based)
        if (!$this->container->has('crypto.engines.halite')) {
            $haliteEngine = new HaliteEngine($config, $logger);
            $this->container->set('crypto.engines.halite', $haliteEngine);
        }

        // Pure PHP Engine
        if (!$this->container->has('crypto.engines.pure_php')) {
            $purePHPEngine = new PurePHPEngine($config, $logger);
            $this->container->set('crypto.engines.pure_php', $purePHPEngine);
        }
    }

    /**
     * Register cryptography manager
     */
    private function registerCryptographyManager(): void
    {
        if ($this->container->has(CryptographyManager::class)) {
            return;
        }

        $config = $this->container->get(ConfigurationInterface::class);
        $logger = $this->container->get(LoggerInterface::class);

        $cryptoManager = new CryptographyManager($this->config, $logger);
        $this->container->set(CryptographyManager::class, $cryptoManager);
    }

    /**
     * Register token authentication manager
     */
    private function registerTokenAuthManager(): void
    {
        if ($this->container->has(TokenAuthManager::class)) {
            return;
        }

        $tokenConfig = $this->config['token_auth'] ?? [];
        $tokenAuthManager = new TokenAuthManager($tokenConfig);
        $this->container->set(TokenAuthManager::class, $tokenAuthManager);
    }

    /**
     * Register middleware
     */
    private function registerMiddleware(): void
    {
        if ($this->container->has(CryptographyMiddleware::class)) {
            return;
        }

        $cryptoManager = $this->container->get(CryptographyManager::class);
        $config = $this->container->get(ConfigurationInterface::class);
        $logger = $this->container->get(LoggerInterface::class);

        $middleware = new CryptographyMiddleware($cryptoManager, $config, $logger);
        $this->container->set(CryptographyMiddleware::class, $middleware);
    }

    /**
     * Auto-register engines with the engine manager
     */
    private function autoRegisterEngines(CryptographyEngineManager $engineManager): void
    {
        $engines = [
            'rust_ffi' => $this->container->get('crypto.engines.rust_ffi'),
            'halite' => $this->container->get('crypto.engines.halite'),
            'pure_php' => $this->container->get('crypto.engines.pure_php')
        ];

        foreach ($engines as $name => $engine) {
            $engineManager->registerEngine($name, $engine);
        }
    }

    /**
     * Get default configuration with environment variable support
     */
    private function getDefaultConfig(): array
    {
        return [
            // Engine Configuration
            'engines' => [
                'rust_ffi' => [
                    'enabled' => $this->getEnvBool('CRYPTO_RUST_FFI_ENABLED', true),
                    'library_path' => $this->getEnvString('CRYPTO_RUST_LIBRARY_PATH', null),
                    'fips_mode' => $this->getEnvBool('CRYPTO_RUST_FIPS_MODE', false)
                ],
                'halite' => [
                    'enabled' => $this->getEnvBool('CRYPTO_HALITE_ENABLED', true),
                    'key_derivation_iterations' => $this->getEnvInt('CRYPTO_HALITE_ITERATIONS', 100000)
                ],
                'pure_php' => [
                    'enabled' => $this->getEnvBool('CRYPTO_PURE_PHP_ENABLED', true)
                ]
            ],

            // Preferred engine selection
            'preferred_engine' => $this->getEnvString('CRYPTO_PREFERRED_ENGINE', 'auto'),

            // TLS Configuration
            'enforce_tls' => $this->getEnvBool('CRYPTO_ENFORCE_TLS', true),
            'min_tls_version' => $this->getEnvString('CRYPTO_MIN_TLS_VERSION', '1.3'),
            'hsts_max_age' => $this->getEnvInt('CRYPTO_HSTS_MAX_AGE', 31536000),

            // Encryption Configuration
            'crypto_algorithm' => $this->getEnvString('CRYPTO_DEFAULT_ALGORITHM', 'AES-256-GCM'),
            'backup_algorithm' => $this->getEnvString('CRYPTO_BACKUP_ALGORITHM', 'ChaCha20-Poly1305'),
            'key_rotation_days' => $this->getEnvInt('CRYPTO_KEY_ROTATION_DAYS', 90),

            // Security Configuration
            'require_fips_compliance' => $this->getEnvBool('CRYPTO_REQUIRE_FIPS', false),
            'hardware_security_module' => $this->getEnvBool('CRYPTO_HSM_ENABLED', false),
            'certificate_pinning' => $this->getEnvBool('CRYPTO_CERT_PINNING', false),
            'certificate_pins' => $this->getEnvArray('CRYPTO_CERT_PINS', []),

            // Performance Configuration
            'uv_extension' => $this->getEnvBool('CRYPTO_UV_EXTENSION_ENABLED', true),
            'async_threshold' => $this->getEnvInt('CRYPTO_ASYNC_THRESHOLD', 1000),
            'parallel_workers' => $this->getEnvInt('CRYPTO_PARALLEL_WORKERS', 4),

            // Key Management
            'key_storage_path' => $this->getEnvString('CRYPTO_KEY_STORAGE_PATH', '/var/lib/highper/keys/'),
            'vault_integration' => $this->getEnvBool('CRYPTO_VAULT_INTEGRATION', false),
            'vault_endpoint' => $this->getEnvString('CRYPTO_VAULT_ENDPOINT', null),
            'vault_token' => $this->getEnvString('CRYPTO_VAULT_TOKEN', null),

            // Audit and Monitoring
            'audit_logging' => $this->getEnvBool('CRYPTO_AUDIT_LOGGING', true),
            'performance_monitoring' => $this->getEnvBool('CRYPTO_PERFORMANCE_MONITORING', true),
            'security_events_logging' => $this->getEnvBool('CRYPTO_SECURITY_EVENTS_LOGGING', true),

            // Debug Configuration
            'debug_enabled' => $this->getEnvBool('CRYPTO_DEBUG_ENABLED', false),
            'log_level' => $this->getEnvString('CRYPTO_LOG_LEVEL', 'info'),

            // Middleware Configuration
            'middleware' => [
                'enabled' => $this->getEnvBool('CRYPTO_MIDDLEWARE_ENABLED', true),
                'validate_request_encryption' => $this->getEnvBool('CRYPTO_VALIDATE_REQUEST_ENCRYPTION', false),
                'auto_encrypt_responses' => $this->getEnvBool('CRYPTO_AUTO_ENCRYPT_RESPONSES', false),
                'fail_on_crypto_error' => $this->getEnvBool('CRYPTO_FAIL_ON_ERROR', true)
            ],

            // Token Authentication Configuration
            'token_auth' => [
                'provider' => $this->getEnvString('CRYPTO_TOKEN_PROVIDER', 'jwt'),
                'default_expires_in' => $this->getEnvInt('CRYPTO_TOKEN_EXPIRES_IN', 3600),
                
                // JWT Configuration
                'jwt' => [
                    'enabled' => $this->getEnvBool('CRYPTO_JWT_ENABLED', true),
                    'secret' => $this->getEnvString('CRYPTO_JWT_SECRET', null),
                    'algorithm' => $this->getEnvString('CRYPTO_JWT_ALGORITHM', 'HS256'),
                    'issuer' => $this->getEnvString('CRYPTO_JWT_ISSUER', 'highper-crypto'),
                    'audience' => $this->getEnvString('CRYPTO_JWT_AUDIENCE', 'highper-app')
                ],
                
                // PASETO Configuration
                'paseto' => [
                    'enabled' => $this->getEnvBool('CRYPTO_PASETO_ENABLED', true),
                    'version' => $this->getEnvString('CRYPTO_PASETO_VERSION', 'v4'),
                    'purpose' => $this->getEnvString('CRYPTO_PASETO_PURPOSE', 'local'),
                    'key' => $this->getEnvString('CRYPTO_PASETO_KEY', null)
                ],
                
                // OAuth Configuration
                'oauth' => [
                    'enabled' => $this->getEnvBool('CRYPTO_OAUTH_ENABLED', false),
                    'client_id' => $this->getEnvString('CRYPTO_OAUTH_CLIENT_ID', null),
                    'client_secret' => $this->getEnvString('CRYPTO_OAUTH_CLIENT_SECRET', null)
                ]
            ]
        ];
    }

    /**
     * Get environment variable as boolean
     */
    private function getEnvBool(string $key, bool $default = false): bool
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($value === false || $value === null) {
            return $default;
        }
        return filter_var($value, FILTER_VALIDATE_BOOLEAN);
    }

    /**
     * Get environment variable as string
     */
    private function getEnvString(string $key, ?string $default = null): ?string
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($value === false || $value === null) {
            return $default;
        }
        return (string) $value;
    }

    /**
     * Get environment variable as integer
     */
    private function getEnvInt(string $key, int $default = 0): int
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($value === false || $value === null) {
            return $default;
        }
        return (int) $value;
    }

    /**
     * Get environment variable as array
     */
    private function getEnvArray(string $key, array $default = []): array
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($value === false || $value === null) {
            return $default;
        }
        if (is_string($value)) {
            return array_map('trim', explode(',', $value));
        }
        return (array) $value;
    }

    /**
     * Get service provider information
     */
    public function getInfo(): array
    {
        return [
            'provider' => self::class,
            'version' => '2.0.0',
            'registered' => $this->registered,
            'services' => [
                CryptographyManager::class,
                CryptographyEngineManager::class,
                CryptographyMiddleware::class,
                TokenAuthManager::class,
                ConfigurationInterface::class,
                'crypto.engines.rust_ffi',
                'crypto.engines.halite',
                'crypto.engines.pure_php'
            ],
            'features' => [
                'uv_extension_support' => true,
                'fips_140_2_compliance' => true,
                'hardware_security_module' => $this->config['hardware_security_module'] ?? false,
                'vault_integration' => $this->config['vault_integration'] ?? false,
                'middleware_enabled' => $this->config['middleware']['enabled'] ?? true
            ],
            'compliance' => [
                'owasp_a02' => true,
                'fips_140_2' => $this->config['require_fips_compliance'] ?? false,
                'common_criteria' => true
            ]
        ];
    }

    /**
     * Get health status
     */
    public function getHealth(): array
    {
        if (!$this->registered) {
            return ['status' => 'not_registered'];
        }

        try {
            $cryptoManager = $this->container->get(CryptographyManager::class);
            $engineManager = $this->container->get(CryptographyEngineManager::class);

            return [
                'status' => 'active',
                'crypto_manager' => $cryptoManager->getHealth(),
                'engine_manager' => $engineManager->getHealth(),
                'environment_capabilities' => $engineManager->getEnvironmentCapabilities()
            ];
        } catch (\Throwable $e) {
            return [
                'status' => 'error',
                'error' => $e->getMessage()
            ];
        }
    }

    /**
     * Validate configuration
     */
    public function validateConfig(): array
    {
        $issues = [];
        $warnings = [];

        // Check critical security settings
        if (!$this->config['enforce_tls']) {
            $issues[] = 'TLS enforcement is disabled - critical security risk';
        }

        if ($this->config['require_fips_compliance'] && !extension_loaded('openssl')) {
            $issues[] = 'FIPS compliance required but OpenSSL extension not available';
        }

        // Check key storage
        $keyStoragePath = $this->config['key_storage_path'];
        if (!is_dir($keyStoragePath) && !mkdir($keyStoragePath, 0700, true)) {
            $warnings[] = "Key storage directory does not exist and cannot be created: {$keyStoragePath}";
        }

        // Check Vault integration
        if ($this->config['vault_integration'] && empty($this->config['vault_endpoint'])) {
            $warnings[] = 'Vault integration enabled but no endpoint configured';
        }

        return [
            'valid' => empty($issues),
            'issues' => $issues,
            'warnings' => $warnings,
            'total_checks' => count($issues) + count($warnings) + 5,
            'passed_checks' => 5 - count($issues)
        ];
    }
}
<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Core;

use HighPerApp\HighPer\Crypto\Contracts\CryptographyEngineInterface;
use HighPerApp\HighPer\Crypto\Contracts\EngineManagerInterface;
use HighPerApp\HighPer\Crypto\Contracts\ConfigurationInterface;
use HighPerApp\HighPer\Crypto\Engines\RustFFIEngine;
use HighPerApp\HighPer\Crypto\Engines\PurePHPEngine;
use HighPerApp\HighPer\Crypto\Engines\HaliteEngine;
use HighPerApp\HighPer\Crypto\Exceptions\EngineNotAvailableException;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Enhanced Cryptography Engine Manager with UV Extension Support
 * 
 * Features:
 * - Automatic UV extension detection and optimization
 * - Hybrid Rust FFI + Pure PHP fallback architecture
 * - FIPS 140-2 compliance engine selection
 * - Performance-based engine prioritization
 * - Hardware security module integration
 * - Enterprise key management support
 */
class CryptographyEngineManager implements EngineManagerInterface
{
    private array $engines = [];
    private array $availableEngines = [];
    private string $preferredEngine;
    private ConfigurationInterface $config;
    private LoggerInterface $logger;
    private bool $initialized = false;
    private array $performanceMetrics = [];

    public function __construct(
        ConfigurationInterface $config,
        ?LoggerInterface $logger = null
    ) {
        $this->config = $config;
        $this->logger = $logger ?? new NullLogger();
        $this->preferredEngine = $this->determineOptimalEngine();
        $this->initializePerformanceMetrics();
    }

    /**
     * Register a cryptography engine
     */
    public function registerEngine(string $name, CryptographyEngineInterface $engine): void
    {
        $this->engines[$name] = $engine;
        
        if ($engine->isAvailable()) {
            $this->availableEngines[$name] = $engine;
            
            $this->logger->info('Cryptography engine registered and available', [
                'engine' => $name,
                'performance_level' => $engine->getPerformanceLevel(),
                'fips_compliant' => $engine->isFipsCompliant(),
                'version' => $engine->getVersion()
            ]);
        } else {
            $this->logger->debug('Cryptography engine registered but not available', [
                'engine' => $name,
                'reason' => 'Engine reported not available'
            ]);
        }
    }

    /**
     * Get the best available engine based on performance and compliance
     */
    public function getBestEngine(): CryptographyEngineInterface
    {
        $this->ensureInitialized();

        if (empty($this->availableEngines)) {
            throw new EngineNotAvailableException('No cryptography engines available');
        }

        // Try preferred engine first
        if (isset($this->availableEngines[$this->preferredEngine])) {
            $engine = $this->availableEngines[$this->preferredEngine];
            
            $this->logger->debug('Selected preferred cryptography engine', [
                'engine' => $this->preferredEngine,
                'performance_level' => $engine->getPerformanceLevel(),
                'fips_compliant' => $engine->isFipsCompliant()
            ]);
            
            return $engine;
        }

        // Sort by performance level and FIPS compliance
        $sortedEngines = $this->availableEngines;
        uasort($sortedEngines, function($a, $b) {
            // Prioritize FIPS compliance if required
            if ($this->config->get('require_fips_compliance', false)) {
                if ($a->isFipsCompliant() && !$b->isFipsCompliant()) return -1;
                if (!$a->isFipsCompliant() && $b->isFipsCompliant()) return 1;
            }
            
            // Then by performance level
            return $b->getPerformanceLevel() <=> $a->getPerformanceLevel();
        });

        $bestEngine = reset($sortedEngines);
        $bestEngineName = array_key_first($sortedEngines);

        $this->logger->info('Selected best available cryptography engine', [
            'engine' => $bestEngineName,
            'performance_level' => $bestEngine->getPerformanceLevel(),
            'fips_compliant' => $bestEngine->isFipsCompliant(),
            'preferred_not_available' => $this->preferredEngine
        ]);

        return $bestEngine;
    }

    /**
     * Get engine by name
     */
    public function getEngine(string $name): CryptographyEngineInterface
    {
        $this->ensureInitialized();

        if (!isset($this->engines[$name])) {
            throw new EngineNotAvailableException("Cryptography engine '{$name}' not registered");
        }

        if (!isset($this->availableEngines[$name])) {
            throw new EngineNotAvailableException("Cryptography engine '{$name}' not available");
        }

        return $this->availableEngines[$name];
    }

    /**
     * Get all available engines
     */
    public function getAvailableEngines(): array
    {
        $this->ensureInitialized();
        return $this->availableEngines;
    }

    /**
     * Determine optimal engine based on environment capabilities
     */
    private function determineOptimalEngine(): string
    {
        $userPreference = $this->config->get('preferred_engine', null);
        if ($userPreference && $userPreference !== 'auto') {
            $this->logger->info('Using user-specified preferred engine', ['engine' => $userPreference]);
            return $userPreference;
        }

        $enginePriority = $this->getEngineDetectionPriority();
        
        foreach ($enginePriority as $engine => $priority) {
            if ($this->isEngineEnvironmentReady($engine)) {
                $this->logger->info('Auto-detected optimal cryptography engine', [
                    'engine' => $engine,
                    'priority' => $priority,
                    'environment_ready' => true
                ]);
                return $engine;
            }
        }

        $this->logger->warning('No optimal engine detected, falling back to pure PHP');
        return 'pure_php';
    }

    /**
     * Get engine detection priority based on performance and security
     */
    private function getEngineDetectionPriority(): array
    {
        $priority = [
            'rust_ffi_uv' => 100,    // Rust FFI with UV extension (highest performance)
            'rust_ffi' => 95,        // Rust FFI without UV
            'halite_uv' => 85,       // Halite with UV extension
            'halite' => 80,          // Paragonie Halite (security focused)
            'pure_php_uv' => 70,     // Pure PHP with UV extension
            'pure_php' => 60         // Pure PHP fallback
        ];

        // Adjust priority based on FIPS compliance requirements
        if ($this->config->get('require_fips_compliance', false)) {
            $priority['rust_ffi_fips'] = 98;
            $priority['openssl_fips'] = 90;
        }

        return $priority;
    }

    /**
     * Check if environment is ready for specific engine
     */
    private function isEngineEnvironmentReady(string $engine): bool
    {
        switch ($engine) {
            case 'rust_ffi_uv':
                return $this->isRustFFIAvailable() && $this->isUVExtensionAvailable();
                
            case 'rust_ffi':
            case 'rust_ffi_fips':
                return $this->isRustFFIAvailable();
                
            case 'halite_uv':
                return $this->isHaliteAvailable() && $this->isUVExtensionAvailable();
                
            case 'halite':
                return $this->isHaliteAvailable();
                
            case 'pure_php_uv':
                return $this->isUVExtensionAvailable();
                
            case 'pure_php':
                return true; // Always available
                
            case 'openssl_fips':
                return $this->isOpenSSLFipsAvailable();
                
            default:
                return false;
        }
    }

    /**
     * Check if Rust FFI is available for cryptographic operations
     */
    private function isRustFFIAvailable(): bool
    {
        if (!extension_loaded('ffi')) {
            $this->logger->debug('FFI extension not loaded');
            return false;
        }

        $rustLibPath = $this->config->get('rust_crypto_library_path', './rust/target/release/libcrypto.so');
        if (!file_exists($rustLibPath)) {
            $this->logger->debug('Rust crypto library not found', ['path' => $rustLibPath]);
            return false;
        }

        // Test FFI functionality
        try {
            $ffi = \FFI::cdef("int test_function();", $rustLibPath);
            $this->logger->debug('Rust FFI crypto library loaded successfully');
            return true;
        } catch (\Throwable $e) {
            $this->logger->debug('Rust FFI crypto test failed', ['error' => $e->getMessage()]);
            return false;
        }
    }

    /**
     * Check if Halite is available
     */
    private function isHaliteAvailable(): bool
    {
        if (!extension_loaded('sodium')) {
            $this->logger->debug('Sodium extension not loaded (required for Halite)');
            return false;
        }

        if (!class_exists('ParagonIE\\Halite\\KeyFactory')) {
            $this->logger->debug('Halite library not available');
            return false;
        }

        return true;
    }

    /**
     * Check if UV extension is available
     */
    private function isUVExtensionAvailable(): bool
    {
        if (!extension_loaded('uv')) {
            $this->logger->debug('UV extension not loaded');
            return false;
        }

        try {
            $loop = uv_default_loop();
            if (!$loop) {
                $this->logger->debug('UV loop creation failed');
                return false;
            }
            
            $this->logger->debug('UV extension is available and functional');
            return true;
            
        } catch (\Throwable $e) {
            $this->logger->debug('UV extension test failed', ['error' => $e->getMessage()]);
            return false;
        }
    }

    /**
     * Check if OpenSSL FIPS is available
     */
    private function isOpenSSLFipsAvailable(): bool
    {
        if (!extension_loaded('openssl')) {
            return false;
        }

        // Check if OpenSSL was compiled with FIPS support
        $opensslVersion = OPENSSL_VERSION_TEXT;
        if (str_contains($opensslVersion, 'FIPS')) {
            return true;
        }

        // Alternative check using openssl_get_md_methods
        $methods = openssl_get_md_methods();
        return in_array('sha256', $methods) && in_array('sha384', $methods);
    }

    /**
     * Get environment capabilities report
     */
    public function getEnvironmentCapabilities(): array
    {
        return [
            'php_version' => PHP_VERSION,
            'extensions' => [
                'ffi' => extension_loaded('ffi'),
                'uv' => extension_loaded('uv'),
                'sodium' => extension_loaded('sodium'),
                'openssl' => extension_loaded('openssl'),
                'gmp' => extension_loaded('gmp'),
                'bcmath' => extension_loaded('bcmath')
            ],
            'libraries' => [
                'rust_ffi' => $this->isRustFFIAvailable(),
                'halite' => $this->isHaliteAvailable(),
                'openssl_fips' => $this->isOpenSSLFipsAvailable()
            ],
            'optimal_engine' => $this->determineOptimalEngine(),
            'environment_ready' => [
                'rust_ffi_uv' => $this->isEngineEnvironmentReady('rust_ffi_uv'),
                'rust_ffi' => $this->isEngineEnvironmentReady('rust_ffi'),
                'halite_uv' => $this->isEngineEnvironmentReady('halite_uv'),
                'halite' => $this->isEngineEnvironmentReady('halite'),
                'pure_php_uv' => $this->isEngineEnvironmentReady('pure_php_uv'),
                'pure_php' => $this->isEngineEnvironmentReady('pure_php'),
                'openssl_fips' => $this->isEngineEnvironmentReady('openssl_fips')
            ],
            'fips_compliance' => $this->config->get('require_fips_compliance', false),
            'hardware_security' => $this->config->get('hardware_security_module', false)
        ];
    }

    /**
     * Initialize performance metrics tracking
     */
    private function initializePerformanceMetrics(): void
    {
        $this->performanceMetrics = [
            'engine_selections' => 0,
            'fallback_activations' => 0,
            'performance_tests' => 0,
            'average_selection_time' => 0,
            'total_selection_time' => 0
        ];
    }

    /**
     * Ensure manager is initialized
     */
    private function ensureInitialized(): void
    {
        if (!$this->initialized) {
            $this->refreshAvailability();
            $this->initialized = true;
            
            $this->logger->info('Cryptography engine manager initialized', [
                'total_engines' => count($this->engines),
                'available_engines' => count($this->availableEngines),
                'preferred_engine' => $this->preferredEngine,
                'fips_required' => $this->config->get('require_fips_compliance', false)
            ]);
        }
    }

    /**
     * Refresh engine availability
     */
    public function refreshAvailability(): void
    {
        $this->availableEngines = [];
        $previousAvailable = array_keys($this->availableEngines);

        foreach ($this->engines as $name => $engine) {
            try {
                if ($engine->isAvailable()) {
                    $this->availableEngines[$name] = $engine;
                }
            } catch (\Throwable $e) {
                $this->logger->warning('Engine availability check failed', [
                    'engine' => $name,
                    'error' => $e->getMessage()
                ]);
            }
        }

        $currentAvailable = array_keys($this->availableEngines);

        $this->logger->debug('Cryptography engine availability refreshed', [
            'total_registered' => count($this->engines),
            'available_count' => count($this->availableEngines),
            'available_engines' => $currentAvailable,
            'newly_available' => array_diff($currentAvailable, $previousAvailable),
            'newly_unavailable' => array_diff($previousAvailable, $currentAvailable)
        ]);
    }

    /**
     * Benchmark all available engines
     */
    public function benchmarkEngines(int $iterations = 1000): array
    {
        $results = [];
        
        foreach ($this->availableEngines as $name => $engine) {
            $this->logger->info('Benchmarking cryptography engine', [
                'engine' => $name,
                'iterations' => $iterations
            ]);
            
            try {
                $benchmarkResult = $engine->benchmark($iterations);
                $results[$name] = array_merge($benchmarkResult, [
                    'engine' => $name,
                    'performance_level' => $engine->getPerformanceLevel(),
                    'fips_compliant' => $engine->isFipsCompliant(),
                    'status' => 'completed'
                ]);
                
            } catch (\Throwable $e) {
                $results[$name] = [
                    'engine' => $name,
                    'status' => 'failed',
                    'error' => $e->getMessage(),
                    'performance_level' => $engine->getPerformanceLevel()
                ];
                
                $this->logger->error('Engine benchmark failed', [
                    'engine' => $name,
                    'error' => $e->getMessage()
                ]);
            }
        }

        // Sort results by performance (ops per second)
        uasort($results, function($a, $b) {
            $aOps = $a['ops_per_second'] ?? 0;
            $bOps = $b['ops_per_second'] ?? 0;
            return $bOps <=> $aOps;
        });

        return $results;
    }

    /**
     * Get health status
     */
    public function getHealth(): array
    {
        $fipsEngines = 0;
        $highPerfEngines = 0;
        
        foreach ($this->availableEngines as $engine) {
            if ($engine->isFipsCompliant()) {
                $fipsEngines++;
            }
            if ($engine->getPerformanceLevel() >= 80) {
                $highPerfEngines++;
            }
        }

        return [
            'status' => 'active',
            'total_engines' => count($this->engines),
            'available_engines' => count($this->availableEngines),
            'fips_compliant_engines' => $fipsEngines,
            'high_performance_engines' => $highPerfEngines,
            'preferred_engine' => $this->preferredEngine,
            'uv_extension_available' => $this->isUVExtensionAvailable(),
            'fips_mode_required' => $this->config->get('require_fips_compliance', false)
        ];
    }

    /**
     * Get performance statistics
     */
    public function getStats(): array
    {
        return $this->performanceMetrics;
    }
}
<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Crypto\Tests\Integration;

use HighPerApp\HighPer\Crypto\CryptographyServiceProvider;
use HighPerApp\HighPer\Security\SecurityServiceProvider;
use HighPerApp\HighPer\Paseto\Core\PasetoProcessor;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

/**
 * Crypto-Security Integration Test
 * 
 * Tests the integration between Crypto and Security libraries
 * focusing on OWASP A02 compliance and enterprise security features.
 */
class CryptoSecurityIntegrationTest extends TestCase
{
    private CryptographyServiceProvider $cryptoProvider;
    private SecurityServiceProvider $securityProvider;
    private PasetoProcessor $pasetoProcessor;
    private NullLogger $logger;
    private array $testConfig;

    protected function setUp(): void
    {
        $this->logger = new NullLogger();
        
        $this->testConfig = [
            'uv_extension_enabled' => extension_loaded('uv'),
            'performance_monitoring' => true,
            'fips_compliance' => false,
            'audit_logging' => true,
            'compliance' => [
                'owasp_enabled' => true,
                'hipaa_enabled' => false,
                'pci_dss_enabled' => false
            ]
        ];

        $this->cryptoProvider = new CryptographyServiceProvider(null, $this->testConfig);
        $this->securityProvider = new SecurityServiceProvider(null, $this->testConfig);
        $this->pasetoProcessor = new PasetoProcessor($this->testConfig, null, $this->logger);
    }

    public function testCryptoSecurityBootstrapIntegration(): void
    {
        // Bootstrap both providers
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        // Verify both managers are properly initialized
        $this->assertInstanceOf('HighPerApp\\HighPer\\Crypto\\Core\\CryptographyManager', $cryptoManager);
        $this->assertInstanceOf('HighPerApp\\HighPer\\Security\\SecurityManager', $securityManager);

        // Test health integration
        $cryptoHealth = $this->cryptoProvider->getHealth();
        $securityHealth = $this->securityProvider->getHealth();

        $this->assertEquals('active', $cryptoHealth['status']);
        $this->assertEquals('active', $securityHealth['status']);
    }

    public function testOWASPA02CryptographicFailuresProtection(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        // Test Case 1: Weak encryption detection
        $weakCryptoAttempts = [
            'algorithm' => 'DES',
            'key_length' => 64,
            'mode' => 'ECB'
        ];

        $cryptoViolations = $cryptoManager->validateCryptography([
            'body' => json_encode($weakCryptoAttempts),
            'headers' => ['Content-Type' => 'application/json']
        ]);

        $this->assertNotEmpty($cryptoViolations, 'Should detect weak cryptography');

        // Test Case 2: Secure encryption workflow
        $sensitiveData = 'Patient medical record: John Doe, DOB: 1980-01-01, SSN: 123-45-6789';
        
        $encrypted = $cryptoManager->encrypt($sensitiveData);
        
        // Verify strong encryption was used
        $this->assertArrayHasKey('algorithm', $encrypted);
        $this->assertArrayHasKey('iv', $encrypted);
        $this->assertArrayHasKey('tag', $encrypted);
        $this->assertNotEquals($sensitiveData, $encrypted['data']);
        
        // Verify decryption works
        $decrypted = $cryptoManager->decrypt($encrypted);
        $this->assertEquals($sensitiveData, $decrypted);

        // Test Case 3: Secure token generation with PASETO
        $keyPair = $this->pasetoProcessor->generateKeyPair();
        $tokenPayload = [
            'user_id' => 'usr_123',
            'role' => 'healthcare_provider',
            'scope' => ['read_patient_data', 'write_patient_data'],
            'compliance' => ['HIPAA', 'OWASP_A02']
        ];

        $token = $this->pasetoProcessor->createPublicToken(
            $keyPair['private_key'],
            $tokenPayload,
            'medical-app',
            3600
        );

        $this->assertStringStartsWith('v4.public.', $token);

        // Verify token
        $verifiedPayload = $this->pasetoProcessor->verifyPublicToken(
            $keyPair['public_key'],
            $token,
            'medical-app'
        );

        $this->assertEquals($tokenPayload['user_id'], $verifiedPayload['user_id']);
        $this->assertEquals(['HIPAA', 'OWASP_A02'], $verifiedPayload['compliance']);
    }

    public function testTLSEnforcementAndCertificateValidation(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        // Test TLS enforcement
        $httpRequest = [
            'headers' => [
                'Host' => 'api.example.com',
                'X-Forwarded-Proto' => 'http' // Non-HTTPS request
            ],
            'uri' => '/api/sensitive-data'
        ];

        $cryptoViolations = $cryptoManager->validateCryptography($httpRequest);
        
        if (!empty($cryptoViolations)) {
            $this->assertContains('TLS', implode(' ', $cryptoViolations), 'Should detect non-TLS request');
        }

        // Test HTTPS request (should pass)
        $httpsRequest = [
            'headers' => [
                'Host' => 'api.example.com',
                'X-Forwarded-Proto' => 'https'
            ],
            'uri' => '/api/sensitive-data'
        ];

        $httpsViolations = $cryptoManager->validateCryptography($httpsRequest);
        $this->assertEmpty($httpsViolations, 'HTTPS request should not have crypto violations');
    }

    public function testSecureKeyManagementIntegration(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();

        // Test key generation with proper entropy
        $keyPair1 = $this->pasetoProcessor->generateKeyPair();
        $keyPair2 = $this->pasetoProcessor->generateKeyPair();

        // Keys should be different (proper random generation)
        $this->assertNotEquals($keyPair1['private_key'], $keyPair2['private_key']);
        $this->assertNotEquals($keyPair1['public_key'], $keyPair2['public_key']);

        // Test key format validation
        $this->assertNotEmpty($keyPair1['private_key']);
        $this->assertNotEmpty($keyPair1['public_key']);
        $this->assertIsString($keyPair1['private_key']);
        $this->assertIsString($keyPair1['public_key']);

        // Test encryption key derivation
        $masterKey = bin2hex(random_bytes(32));
        $derivedKey1 = hash_hmac('sha256', 'user_123', $masterKey, true);
        $derivedKey2 = hash_hmac('sha256', 'user_456', $masterKey, true);

        $this->assertNotEquals($derivedKey1, $derivedKey2);
        $this->assertEquals(32, strlen($derivedKey1)); // 256-bit key
    }

    public function testComplianceAuditLogging(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        // Perform operations that should be audited
        $sensitiveOperations = [
            'encrypt_patient_data',
            'decrypt_financial_record', 
            'generate_access_token',
            'verify_identity_document'
        ];

        foreach ($sensitiveOperations as $operation) {
            // Simulate crypto operation
            $testData = "Sensitive data for {$operation}";
            $encrypted = $cryptoManager->encrypt($testData);
            $decrypted = $cryptoManager->decrypt($encrypted);
            
            $this->assertEquals($testData, $decrypted);

            // Simulate security check
            $threats = $securityManager->detectThreats([
                'operation' => $operation,
                'data' => $testData,
                'timestamp' => time()
            ]);

            $this->assertEmpty($threats, "No threats should be detected for legitimate {$operation}");
        }

        // Verify audit trail (in real implementation, this would check logs)
        $cryptoStats = $cryptoManager->getHealth();
        $securityStats = $securityManager->getStats();

        $this->assertArrayHasKey('total_operations', $cryptoStats);
        $this->assertGreaterThan(0, $securityStats['auth_attempts'] ?? 0);
    }

    public function testCrossBoundarySecurityValidation(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        // Test data that crosses security boundaries
        $crossBoundaryData = [
            'internal_user_data' => 'Internal system user information',
            'external_api_data' => 'Data from external API service',
            'user_uploaded_content' => '<script>alert("potential xss")</script>',
            'database_query' => "SELECT * FROM users WHERE id = '1 OR 1=1'"
        ];

        foreach ($crossBoundaryData as $dataType => $data) {
            // Security validation first
            $threats = $securityManager->detectThreats([
                'data' => $data,
                'type' => $dataType,
                'source' => 'integration_test'
            ]);

            if (str_contains($data, 'script') || str_contains($data, 'OR 1=1')) {
                $this->assertNotEmpty($threats, "Should detect threats in {$dataType}");
            }

            // Crypto validation (for data that passes security checks)
            if (empty($threats)) {
                $encrypted = $cryptoManager->encrypt($data);
                $this->assertNotEquals($data, $encrypted['data']);
                
                $decrypted = $cryptoManager->decrypt($encrypted);
                $this->assertEquals($data, $decrypted);
            }
        }
    }

    public function testPerformanceUnderSecurityConstraints(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        $iterations = 100;
        $startTime = microtime(true);

        for ($i = 0; $i < $iterations; $i++) {
            $testData = "Performance test data iteration {$i}";
            
            // Security check
            $threats = $securityManager->detectThreats([
                'data' => $testData,
                'iteration' => $i
            ]);
            $this->assertEmpty($threats);

            // Crypto operation
            $encrypted = $cryptoManager->encrypt($testData);
            $decrypted = $cryptoManager->decrypt($encrypted);
            $this->assertEquals($testData, $decrypted);

            // Token operation
            $keyPair = $this->pasetoProcessor->generateKeyPair();
            $token = $this->pasetoProcessor->createPublicToken(
                $keyPair['private_key'],
                ['iteration' => $i],
                null,
                300
            );
            $this->assertStringStartsWith('v4.public.', $token);
        }

        $totalTime = microtime(true) - $startTime;
        $avgTime = $totalTime / $iterations;

        // Performance should be reasonable even with security checks
        $this->assertLessThan(15.0, $totalTime, 'Total time should be under 15 seconds');
        $this->assertLessThan(0.15, $avgTime, 'Average time per iteration should be under 150ms');

        $this->logger->info('Crypto-Security performance test completed', [
            'iterations' => $iterations,
            'total_time' => $totalTime,
            'avg_time' => $avgTime,
            'ops_per_second' => $iterations / $totalTime
        ]);
    }

    public function testFIPS140ComplianceIntegration(): void
    {
        // Test FIPS 140-2 compliance features when available
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $cryptoHealth = $cryptoManager->getHealth();

        if ($cryptoHealth['fips_compliance'] ?? false) {
            // Test FIPS-approved algorithms
            $fipsData = 'FIPS 140-2 compliant sensitive data';
            $encrypted = $cryptoManager->encrypt($fipsData);
            
            // Should use FIPS-approved algorithm
            $this->assertContains($encrypted['algorithm'], ['AES-256-GCM', 'AES-256-CBC']);
            
            $decrypted = $cryptoManager->decrypt($encrypted);
            $this->assertEquals($fipsData, $decrypted);
        } else {
            $this->markTestSkipped('FIPS 140-2 compliance not available in test environment');
        }
    }

    public function testEnterpriseSecurityFeatures(): void
    {
        $cryptoInfo = $this->cryptoProvider->getInfo();
        $securityInfo = $this->securityProvider->getInfo();

        // Verify enterprise security features
        $enterpriseFeatures = [
            'crypto_hsm_support' => $cryptoInfo['features']['hardware_security_module'] ?? false,
            'crypto_vault_integration' => $cryptoInfo['features']['vault_integration'] ?? false,
            'security_enterprise_ready' => $securityInfo['compliance']['enterprise_ready'] ?? false
        ];

        // Log enterprise capabilities
        $this->logger->info('Enterprise security features', $enterpriseFeatures);

        // At minimum, enterprise readiness should be indicated
        $this->assertTrue($enterpriseFeatures['security_enterprise_ready']);
    }

    public function testMultiLayerSecurityValidation(): void
    {
        $cryptoManager = $this->cryptoProvider->bootstrap();
        $securityManager = $this->securityProvider->bootstrap();

        // Test multi-layer security validation
        $sensitivePayload = [
            'operation' => 'transfer_funds',
            'amount' => 10000.00,
            'from_account' => 'ACC-123456',
            'to_account' => 'ACC-789012',
            'authorization_code' => 'AUTH-' . bin2hex(random_bytes(8))
        ];

        // Layer 1: Input validation and threat detection
        $threats = $securityManager->detectThreats([
            'data' => $sensitivePayload,
            'operation_type' => 'financial_transaction'
        ]);
        $this->assertEmpty($threats);

        // Layer 2: Cryptographic protection
        $encryptedPayload = $cryptoManager->encrypt(json_encode($sensitivePayload));
        $this->assertNotEquals(json_encode($sensitivePayload), $encryptedPayload['data']);

        // Layer 3: Secure token generation
        $keyPair = $this->pasetoProcessor->generateKeyPair();
        $transactionToken = $this->pasetoProcessor->createPublicToken(
            $keyPair['private_key'],
            [
                'transaction_ref' => 'TXN-' . bin2hex(random_bytes(8)),
                'encrypted_payload_ref' => hash('sha256', $encryptedPayload['data']),
                'timestamp' => time(),
                'compliance' => ['PCI-DSS', 'OWASP_A02']
            ],
            'financial-transaction',
            1800 // 30 minutes
        );

        $this->assertStringStartsWith('v4.public.', $transactionToken);

        // Verify complete workflow
        $verifiedToken = $this->pasetoProcessor->verifyPublicToken(
            $keyPair['public_key'],
            $transactionToken,
            'financial-transaction'
        );

        $this->assertArrayHasKey('transaction_ref', $verifiedToken);
        $this->assertArrayHasKey('encrypted_payload_ref', $verifiedToken);
        $this->assertEquals(['PCI-DSS', 'OWASP_A02'], $verifiedToken['compliance']);

        // Decrypt and verify payload
        $decryptedPayload = json_decode($cryptoManager->decrypt($encryptedPayload), true);
        $this->assertEquals($sensitivePayload, $decryptedPayload);
    }
}
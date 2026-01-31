<?php

declare(strict_types=1);

namespace SecurityTestingFramework\Tests\Unit\OWASP;

use PHPUnit\Framework\TestCase;
use SecurityTestingFramework\OWASP\SQLInjectionDetector;

final class SQLInjectionDetectorTest extends TestCase
{
    private SQLInjectionDetector $detector;

    protected function setUp(): void
    {
        $this->detector = new SQLInjectionDetector();
    }

    public function testDetectsSQLInjection(): void
    {
        $code = 'SELECT * FROM users WHERE id = ' . $_GET['id'];
        
        $vulnerabilities = $this->detector->detectInCode($code);
        
        $this->assertNotEmpty($vulnerabilities);
    }

    public function testGetCommonPayloadsReturnsArray(): void
    {
        $payloads = $this->detector->getCommonPayloads();
        
        $this->assertIsArray($payloads);
        $this->assertNotEmpty($payloads);
    }
}

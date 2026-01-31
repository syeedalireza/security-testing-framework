<?php

declare(strict_types=1);

namespace SecurityTestingFramework\Tests\Unit\OWASP;

use PHPUnit\Framework\TestCase;
use SecurityTestingFramework\OWASP\XSSDetector;

final class XSSDetectorTest extends TestCase
{
    private XSSDetector $detector;

    protected function setUp(): void
    {
        $this->detector = new XSSDetector();
    }

    public function testDetectsXSSInCode(): void
    {
        $code = '<?php echo $_GET["input"]; ?>';
        
        $vulnerabilities = $this->detector->detectInCode($code);
        
        $this->assertNotEmpty($vulnerabilities);
    }

    public function testSanitizeRemovesXSS(): void
    {
        $input = '<script>alert("XSS")</script>';
        
        $sanitized = $this->detector->sanitize($input);
        
        $this->assertStringNotContainsString('<script>', $sanitized);
    }

    public function testIsSafeDetectsDangerousInput(): void
    {
        $dangerous = '<script>alert(1)</script>';
        
        $this->assertFalse($this->detector->isSafe($dangerous));
    }

    public function testIsSafeAllowsSafeInput(): void
    {
        $safe = 'Hello World';
        
        $this->assertTrue($this->detector->isSafe($safe));
    }
}

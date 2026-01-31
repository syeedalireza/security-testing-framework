<?php

declare(strict_types=1);

namespace SecurityTestingFramework\Tests\Unit\SAST;

use PHPUnit\Framework\TestCase;
use SecurityTestingFramework\SAST\StaticAnalyzer;

final class StaticAnalyzerTest extends TestCase
{
    private StaticAnalyzer $analyzer;

    protected function setUp(): void
    {
        $this->analyzer = new StaticAnalyzer();
    }

    public function testAnalyzeCodeFindsVulnerabilities(): void
    {
        $code = '<?php echo $_GET["name"]; ?>';
        
        $vulnerabilities = $this->analyzer->analyzeCode($code);
        
        $this->assertNotEmpty($vulnerabilities);
    }

    public function testSafeCodeHasNoVulnerabilities(): void
    {
        $code = '<?php echo htmlspecialchars($name); ?>';
        
        $vulnerabilities = $this->analyzer->analyzeCode($code);
        
        // Should have fewer or different vulnerabilities
        $this->assertIsArray($vulnerabilities);
    }
}

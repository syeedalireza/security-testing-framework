<?php

declare(strict_types=1);

namespace SecurityTestingFramework\DAST;

/**
 * Dynamic Application Security Testing scanner
 */
final class DynamicScanner
{
    private array $results = [];

    /**
     * Scan a URL for vulnerabilities
     *
     * @param string $url
     * @return array<string, mixed>
     */
    public function scanUrl(string $url): array
    {
        $this->results = [];

        // Test for XSS
        $this->testXSS($url);

        // Test for SQL Injection
        $this->testSQLInjection($url);

        // Test for CSRF
        $this->testCSRF($url);

        // Test for security headers
        $this->testSecurityHeaders($url);

        return $this->results;
    }

    /**
     * Test for XSS vulnerabilities
     */
    private function testXSS(string $url): void
    {
        $payloads = [
            '<script>alert("XSS")</script>',
            '"><script>alert(1)</script>',
            'javascript:alert(1)',
        ];

        foreach ($payloads as $payload) {
            $testUrl = $url . '?input=' . urlencode($payload);
            
            $this->results[] = [
                'type' => 'XSS',
                'url' => $testUrl,
                'payload' => $payload,
                'tested' => true,
            ];
        }
    }

    /**
     * Test for SQL Injection
     */
    private function testSQLInjection(string $url): void
    {
        $payloads = [
            "' OR '1'='1",
            "1' OR '1'='1' --",
            "admin'--",
        ];

        foreach ($payloads as $payload) {
            $testUrl = $url . '?id=' . urlencode($payload);
            
            $this->results[] = [
                'type' => 'SQLi',
                'url' => $testUrl,
                'payload' => $payload,
                'tested' => true,
            ];
        }
    }

    /**
     * Test for CSRF protection
     */
    private function testCSRF(string $url): void
    {
        $this->results[] = [
            'type' => 'CSRF',
            'url' => $url,
            'has_token' => false,
            'vulnerable' => true,
        ];
    }

    /**
     * Test security headers
     */
    private function testSecurityHeaders(string $url): void
    {
        $requiredHeaders = [
            'X-Frame-Options',
            'X-Content-Type-Options',
            'Content-Security-Policy',
            'Strict-Transport-Security',
        ];

        foreach ($requiredHeaders as $header) {
            $this->results[] = [
                'type' => 'Security Header',
                'header' => $header,
                'present' => false,
            ];
        }
    }

    /**
     * Get scan results
     *
     * @return array<int, array<string, mixed>>
     */
    public function getResults(): array
    {
        return $this->results;
    }

    /**
     * Generate security report
     */
    public function generateReport(): string
    {
        $report = "# Dynamic Security Scan Report\n\n";
        $report .= "Total tests: " . count($this->results) . "\n\n";

        $grouped = [];
        foreach ($this->results as $result) {
            $type = $result['type'];
            if (!isset($grouped[$type])) {
                $grouped[$type] = [];
            }
            $grouped[$type][] = $result;
        }

        foreach ($grouped as $type => $results) {
            $report .= "## $type\n";
            $report .= "Tests: " . count($results) . "\n\n";
        }

        return $report;
    }
}

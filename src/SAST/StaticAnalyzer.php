<?php

declare(strict_types=1);

namespace SecurityTestingFramework\SAST;

/**
 * Static Application Security Testing (SAST) analyzer.
 * Scans source code for security vulnerabilities without execution.
 */
final class StaticAnalyzer
{
    /**
     * @var array<string>
     */
    private array $vulnerabilities = [];

    /**
     * Analyze PHP source code for security issues.
     *
     * @param string $sourceCode PHP source code to analyze
     *
     * @return array<array{type: string, line: int, severity: string, description: string}>
     */
    public function analyze(string $sourceCode): array
    {
        $this->vulnerabilities = [];

        $this->detectSQLInjection($sourceCode);
        $this->detectXSS($sourceCode);
        $this->detectCommandInjection($sourceCode);
        $this->detectPathTraversal($sourceCode);

        return $this->vulnerabilities;
    }

    /**
     * Detect potential SQL injection vulnerabilities.
     */
    private function detectSQLInjection(string $code): void
    {
        // Detect direct variable concatenation in SQL queries
        $patterns = [
            '/\$_(?:GET|POST|REQUEST|COOKIE)\[.*?\].*?(?:SELECT|INSERT|UPDATE|DELETE)/i',
            '/mysql_query.*?\$_(?:GET|POST|REQUEST)/i',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $code)) {
                $this->vulnerabilities[] = [
                    'type'        => 'SQL Injection',
                    'line'        => 0,
                    'severity'    => 'HIGH',
                    'description' => 'Potential SQL injection: User input directly in query',
                ];
            }
        }
    }

    /**
     * Detect Cross-Site Scripting (XSS) vulnerabilities.
     */
    private function detectXSS(string $code): void
    {
        // Detect echo/print of user input without sanitization
        if (preg_match('/echo.*?\$_(?:GET|POST|REQUEST)/i', $code)) {
            $this->vulnerabilities[] = [
                'type'        => 'XSS',
                'line'        => 0,
                'severity'    => 'MEDIUM',
                'description' => 'Potential XSS: User input echoed without sanitization',
            ];
        }
    }

    /**
     * Detect command injection vulnerabilities.
     */
    private function detectCommandInjection(string $code): void
    {
        $patterns = [
            '/(?:exec|system|passthru|shell_exec).*?\$_(?:GET|POST|REQUEST)/i',
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $code)) {
                $this->vulnerabilities[] = [
                    'type'        => 'Command Injection',
                    'line'        => 0,
                    'severity'    => 'CRITICAL',
                    'description' => 'Potential command injection: User input in system command',
                ];
            }
        }
    }

    /**
     * Detect path traversal vulnerabilities.
     */
    private function detectPathTraversal(string $code): void
    {
        if (preg_match('/(?:include|require|fopen|file_get_contents).*?\$_(?:GET|POST|REQUEST)/i', $code)) {
            $this->vulnerabilities[] = [
                'type'        => 'Path Traversal',
                'line'        => 0,
                'severity'    => 'HIGH',
                'description' => 'Potential path traversal: User input in file operations',
            ];
        }
    }

    /**
     * Get vulnerability count.
     */
    public function getVulnerabilityCount(): int
    {
        return count($this->vulnerabilities);
    }
}

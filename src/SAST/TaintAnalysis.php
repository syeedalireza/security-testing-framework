<?php

declare(strict_types=1);

namespace SecurityTestingFramework\SAST;

/**
 * Taint analysis for tracking untrusted data flow
 */
final class TaintAnalysis
{
    private array $taintedVariables = [];
    private array $sanitizedVariables = [];

    /**
     * Mark a variable as tainted (from user input)
     */
    public function markTainted(string $variableName, string $source): void
    {
        $this->taintedVariables[$variableName] = [
            'source' => $source,
            'timestamp' => time(),
        ];
    }

    /**
     * Mark a variable as sanitized
     */
    public function markSanitized(string $variableName): void
    {
        $this->sanitizedVariables[$variableName] = time();
        unset($this->taintedVariables[$variableName]);
    }

    /**
     * Check if a variable is tainted
     */
    public function isTainted(string $variableName): bool
    {
        return isset($this->taintedVariables[$variableName]);
    }

    /**
     * Get all tainted variables
     *
     * @return array<string, array<string, mixed>>
     */
    public function getTaintedVariables(): array
    {
        return $this->taintedVariables;
    }

    /**
     * Analyze code for taint flow
     *
     * @param string $code
     * @return array<int, array<string, mixed>>
     */
    public function analyzeCode(string $code): array
    {
        $vulnerabilities = [];

        // Check for direct SQL injection
        if (preg_match_all('/\$_(GET|POST|REQUEST)\[([^\]]+)\]/', $code, $matches)) {
            foreach ($matches[0] as $match) {
                $vulnerabilities[] = [
                    'type' => 'taint_source',
                    'severity' => 'high',
                    'variable' => $match,
                    'description' => 'Untrusted user input detected',
                ];
            }
        }

        // Check for SQL queries with user input
        if (preg_match('/query\s*\([^)]*\$_(GET|POST|REQUEST)/', $code)) {
            $vulnerabilities[] = [
                'type' => 'sql_injection',
                'severity' => 'critical',
                'description' => 'User input used in SQL query without sanitization',
            ];
        }

        // Check for eval with user input
        if (preg_match('/eval\s*\([^)]*\$_(GET|POST|REQUEST)/', $code)) {
            $vulnerabilities[] = [
                'type' => 'code_injection',
                'severity' => 'critical',
                'description' => 'User input used in eval() function',
            ];
        }

        return $vulnerabilities;
    }

    /**
     * Generate taint flow report
     */
    public function generateReport(): string
    {
        $report = "# Taint Analysis Report\n\n";
        $report .= "Total tainted variables: " . count($this->taintedVariables) . "\n";
        $report .= "Total sanitized variables: " . count($this->sanitizedVariables) . "\n\n";

        if (!empty($this->taintedVariables)) {
            $report .= "## Tainted Variables:\n\n";
            foreach ($this->taintedVariables as $name => $info) {
                $report .= "- `$name` from {$info['source']}\n";
            }
        }

        return $report;
    }
}

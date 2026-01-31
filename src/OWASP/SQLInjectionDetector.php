<?php

declare(strict_types=1);

namespace SecurityTestingFramework\OWASP;

/**
 * SQL Injection detector based on OWASP Top 10.
 */
final class SQLInjectionDetector
{
    /**
     * Test for SQL injection vulnerabilities.
     *
     * @param string $input User input to test
     *
     * @return bool True if potential SQLi detected
     */
    public function detect(string $input): bool
    {
        $sqlPatterns = [
            '/(\bOR\b|\bAND\b).*?=.*?/i',
            '/UNION.*?SELECT/i',
            '/;.*?(DROP|DELETE|UPDATE|INSERT)/i',
            '/--/',
            '/\/\*.*?\*\//',
        ];

        foreach ($sqlPatterns as $pattern) {
            if (preg_match($pattern, $input)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Sanitize input to prevent SQL injection.
     */
    public function sanitize(string $input): string
    {
        return addslashes($input);
    }
}

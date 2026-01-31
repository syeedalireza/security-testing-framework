<?php

declare(strict_types=1);

namespace SecurityTestingFramework\Fuzzing;

/**
 * Fuzzing engine for security testing.
 * Generates malicious inputs to test application robustness.
 */
final class FuzzEngine
{
    /**
     * Generate fuzzing payloads.
     *
     * @return array<string> Array of fuzzing test strings
     */
    public function generatePayloads(): array
    {
        return [
            // SQL Injection payloads
            "' OR '1'='1",
            "1' UNION SELECT NULL--",
            "admin'--",

            // XSS payloads
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert(1)>",

            // Path traversal
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\config\\sam",

            // Command injection
            "; ls -la",
            "| cat /etc/passwd",

            // Buffer overflow
            str_repeat('A', 10000),

            // Null bytes
            "test\0.php",
        ];
    }

    /**
     * Test function with fuzzing payloads.
     *
     * @param callable $target Target function to fuzz
     *
     * @return array<array{payload: string, exception: ?string}>
     */
    public function fuzz(callable $target): array
    {
        $results = [];

        foreach ($this->generatePayloads() as $payload) {
            try {
                $target($payload);
                $results[] = [
                    'payload'   => $payload,
                    'exception' => null,
                ];
            } catch (\Throwable $e) {
                $results[] = [
                    'payload'   => $payload,
                    'exception' => $e->getMessage(),
                ];
            }
        }

        return $results;
    }
}

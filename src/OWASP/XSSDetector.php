<?php

declare(strict_types=1);

namespace SecurityTestingFramework\OWASP;

/**
 * XSS (Cross-Site Scripting) vulnerability detector
 */
final class XSSDetector
{
    /**
     * Detect potential XSS vulnerabilities in code
     *
     * @param string $code
     * @return array<int, array<string, mixed>>
     */
    public function detectInCode(string $code): array
    {
        $vulnerabilities = [];

        // Check for echo/print with user input
        if (preg_match_all('/(?:echo|print)\s+\$_(GET|POST|REQUEST)\[([^\]]+)\]/', $code, $matches)) {
            foreach ($matches[0] as $match) {
                $vulnerabilities[] = [
                    'type' => 'XSS',
                    'severity' => 'high',
                    'description' => 'Unescaped user input in output',
                    'code' => $match,
                    'recommendation' => 'Use htmlspecialchars() or htmlentities()',
                ];
            }
        }

        // Check for innerHTML assignments with user data
        if (preg_match('/innerHTML\s*=\s*.*\$_(GET|POST|REQUEST)/', $code)) {
            $vulnerabilities[] = [
                'type' => 'DOM XSS',
                'severity' => 'high',
                'description' => 'User input assigned to innerHTML',
                'recommendation' => 'Use textContent or sanitize input',
            ];
        }

        return $vulnerabilities;
    }

    /**
     * Test if input is safe from XSS
     */
    public function isSafe(string $input): bool
    {
        $dangerous = [
            '<script',
            'javascript:',
            'onerror=',
            'onclick=',
            '<iframe',
        ];

        foreach ($dangerous as $pattern) {
            if (stripos($input, $pattern) !== false) {
                return false;
            }
        }

        return true;
    }

    /**
     * Sanitize input to prevent XSS
     */
    public function sanitize(string $input): string
    {
        return htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /**
     * Validate common XSS payloads
     *
     * @return array<string>
     */
    public function getCommonPayloads(): array
    {
        return [
            '<script>alert("XSS")</script>',
            '"><script>alert(1)</script>',
            '<img src=x onerror=alert(1)>',
            '<svg onload=alert(1)>',
            'javascript:alert(1)',
            '<iframe src="javascript:alert(1)">',
        ];
    }
}

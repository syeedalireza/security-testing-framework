<?php

declare(strict_types=1);

namespace SecurityTestingFramework\OWASP;

/**
 * CSRF (Cross-Site Request Forgery) protection validator
 */
final class CSRFValidator
{
    private string $tokenName = 'csrf_token';
    private int $tokenLength = 32;

    /**
     * Generate a CSRF token
     */
    public function generateToken(): string
    {
        return bin2hex(random_bytes($this->tokenLength));
    }

    /**
     * Validate CSRF token
     */
    public function validateToken(string $token, string $expectedToken): bool
    {
        return hash_equals($expectedToken, $token);
    }

    /**
     * Check if request has CSRF token
     *
     * @param array<string, mixed> $request
     */
    public function hasToken(array $request): bool
    {
        return isset($request[$this->tokenName]) && !empty($request[$this->tokenName]);
    }

    /**
     * Detect missing CSRF protection in code
     *
     * @param string $code
     * @return array<int, array<string, mixed>>
     */
    public function detectMissingProtection(string $code): array
    {
        $vulnerabilities = [];

        // Check for forms without CSRF tokens
        if (preg_match_all('/<form[^>]*method=["\']post["\']/i', $code, $matches)) {
            foreach ($matches[0] as $match) {
                if (!preg_match('/csrf|token/i', $code)) {
                    $vulnerabilities[] = [
                        'type' => 'CSRF',
                        'severity' => 'medium',
                        'description' => 'POST form without CSRF protection',
                        'recommendation' => 'Add CSRF token to form',
                    ];
                }
            }
        }

        return $vulnerabilities;
    }

    /**
     * Set custom token name
     */
    public function setTokenName(string $name): void
    {
        $this->tokenName = $name;
    }

    /**
     * Get token name
     */
    public function getTokenName(): string
    {
        return $this->tokenName;
    }
}

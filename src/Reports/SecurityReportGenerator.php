<?php

declare(strict_types=1);

namespace SecurityTestingFramework\Reports;

/**
 * Security vulnerability report generator
 */
final class SecurityReportGenerator
{
    private array $vulnerabilities = [];

    /**
     * Add a vulnerability to the report
     *
     * @param array<string, mixed> $vulnerability
     */
    public function addVulnerability(array $vulnerability): void
    {
        $this->vulnerabilities[] = $vulnerability;
    }

    /**
     * Get all vulnerabilities
     *
     * @return array<int, array<string, mixed>>
     */
    public function getVulnerabilities(): array
    {
        return $this->vulnerabilities;
    }

    /**
     * Get vulnerabilities by severity
     *
     * @param string $severity
     * @return array<int, array<string, mixed>>
     */
    public function getBySeverity(string $severity): array
    {
        return array_filter(
            $this->vulnerabilities,
            fn($v) => ($v['severity'] ?? '') === $severity
        );
    }

    /**
     * Generate HTML report
     */
    public function generateHTML(): string
    {
        $critical = count($this->getBySeverity('critical'));
        $high = count($this->getBySeverity('high'));
        $medium = count($this->getBySeverity('medium'));

        $html = "<!DOCTYPE html><html><head><title>Security Report</title></head><body>";
        $html .= "<h1>Security Vulnerability Report</h1>";
        $html .= "<h2>Summary</h2>";
        $html .= "<p>Critical: $critical | High: $high | Medium: $medium</p>";
        $html .= "</body></html>";

        return $html;
    }

    /**
     * Generate JSON report
     */
    public function generateJSON(): string
    {
        return json_encode([
            'total' => count($this->vulnerabilities),
            'critical' => count($this->getBySeverity('critical')),
            'high' => count($this->getBySeverity('high')),
            'medium' => count($this->getBySeverity('medium')),
            'vulnerabilities' => $this->vulnerabilities,
        ], JSON_PRETTY_PRINT);
    }

    /**
     * Clear all vulnerabilities
     */
    public function clear(): void
    {
        $this->vulnerabilities = [];
    }
}

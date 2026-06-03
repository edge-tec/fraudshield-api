<?php

namespace App\Services;

class FraudScoringService
{
    public function calculateScore(array $ipSignals, array $deviceSignals = [], array $behaviorSignals = []): array
    {
        // IP Risk = 25%
        $ipRisk = ($ipSignals['vpn_probability'] * 30) + 
                  ($ipSignals['proxy_probability'] * 40) + 
                  ($ipSignals['tor_probability'] * 100) + 
                  ($ipSignals['datacenter_probability'] * 20);
        $ipRisk = min(100, $ipRisk);

        // Mock remaining signals if not provided
        $deviceRisk = $deviceSignals['risk'] ?? rand(10, 50);
        $behaviorRisk = $behaviorSignals['risk'] ?? rand(10, 50);
        $geoRisk = rand(10, 40);
        $networkRisk = rand(10, 60);

        // Weighted Model
        $fraudScore = round(
            ($ipRisk * 0.25) +
            ($deviceRisk * 0.20) +
            ($behaviorRisk * 0.20) +
            ($geoRisk * 0.15) +
            ($networkRisk * 0.20)
        );

        $riskLevel = 'CLEAN';
        if ($fraudScore > 20) $riskLevel = 'LOW_RISK';
        if ($fraudScore > 40) $riskLevel = 'SUSPICIOUS';
        if ($fraudScore > 60) $riskLevel = 'HIGH_RISK';
        if ($fraudScore > 85) $riskLevel = 'CRITICAL_FRAUD';

        return [
            'fraud_score' => $fraudScore,
            'risk_level' => $riskLevel,
            'detections' => [
                'vpn' => $ipSignals['vpn_probability'],
                'proxy' => $ipSignals['proxy_probability'],
                'tor' => $ipSignals['tor_probability'],
                'datacenter' => $ipSignals['datacenter_probability'],
            ]
        ];
    }
}

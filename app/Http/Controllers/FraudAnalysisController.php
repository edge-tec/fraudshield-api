<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

use App\Services\IpIntelligenceService;
use App\Services\FraudScoringService;
use Illuminate\Http\JsonResponse;

class FraudAnalysisController extends Controller
{
    private IpIntelligenceService $ipService;
    private FraudScoringService $fraudScoringService;

    public function __construct(
        IpIntelligenceService $ipService, 
        FraudScoringService $fraudScoringService
    ) {
        $this->ipService = $ipService;
        $this->fraudScoringService = $fraudScoringService;
    }

    public function analyzeIp(string $ip): JsonResponse
    {
        // 1. Gather IP Intelligence & Deterministic Geo-Lock
        $ipIntelligence = $this->ipService->analyzeIp($ip);

        // 2. Score the Fraud Risk
        $fraudScore = $this->fraudScoringService->calculateScore($ipIntelligence['signals']);

        // 3. Construct the exact JSON response requested
        return response()->json([
            'ip' => $ipIntelligence['ip'],
            'geo' => $ipIntelligence['geo'],
            'fraud_score' => $fraudScore['fraud_score'],
            'risk_level' => $fraudScore['risk_level'],
            'detections' => $fraudScore['detections'],
        ]);
    }
}

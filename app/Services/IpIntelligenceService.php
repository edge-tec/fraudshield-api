<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class IpIntelligenceService
{
    private GeoLockService $geoLockService;

    public function __construct(GeoLockService $geoLockService)
    {
        $this->geoLockService = $geoLockService;
    }

    public function analyzeIp(string $ip): array
    {
        // 1. Gather Real Data from ipinfo.io (HTTPS)
        $apiData = [];
        try {
            $response = Http::timeout(3)->get("https://ipinfo.io/{$ip}/json");
            if ($response->successful() && !isset($response->json()['bogon'])) {
                $apiData = $response->json();
            } else {
                Log::warning("IPINFO failed for IP: {$ip}");
            }
        } catch (\Exception $e) {
            Log::error("IPINFO error for IP {$ip}: " . $e->getMessage());
        }

        // 2. Resolve Geolocation deterministically through the GeoLockService
        $geoResult = $this->geoLockService->resolveAndLockGeolocation($ip, $apiData);

        // 3. Generate IP threat signals
        $org = $apiData['org'] ?? '';
        $isDatacenter = preg_match('/(AWS|Google|Azure|DigitalOcean|Hetzner|Linode|OVH|Choopa)/i', $org);
        
        $vpnProb = $isDatacenter ? 0.85 : 0.05;
        $proxyProb = $isDatacenter ? 0.75 : 0.02;
        $torProb = 0.01;
        $dcProb = $isDatacenter ? 0.95 : 0.05;

        return [
            'ip' => $ip,
            'geo' => [
                'country' => $geoResult['country'],
                'region' => $geoResult['region'],
                'city' => $geoResult['city'],
                'asn' => $geoResult['asn'],
                'isp' => $geoResult['isp'],
                'locked' => $geoResult['locked'] ?? true,
                'source_of_truth' => $geoResult['source'],
            ],
            'signals' => [
                'vpn_probability' => $vpnProb,
                'proxy_probability' => $proxyProb,
                'tor_probability' => $torProb,
                'datacenter_probability' => $dcProb,
            ]
        ];
    }
}

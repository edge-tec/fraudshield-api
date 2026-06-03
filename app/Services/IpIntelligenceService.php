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
        // 1. Gather Real Data from ip-api.com
        $apiData = [];
        try {
            $response = Http::timeout(3)->get("http://ip-api.com/json/{$ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,proxy,hosting");
            if ($response->successful() && $response->json('status') === 'success') {
                $apiData = $response->json();
            } else {
                Log::warning("IP-API failed for IP: {$ip}");
            }
        } catch (\Exception $e) {
            Log::error("IP-API error for IP {$ip}: " . $e->getMessage());
        }

        // 2. Resolve Geolocation deterministically through the GeoLockService
        $geoResult = $this->geoLockService->resolveAndLockGeolocation($ip, $apiData);

        // 3. Generate IP threat signals using real flags
        $vpnProb = ($apiData['proxy'] ?? false) ? 0.95 : 0.05;
        $proxyProb = ($apiData['proxy'] ?? false) ? 0.90 : 0.02;
        $torProb = 0.01; // Tor requires a specialized list, default to low
        $dcProb = ($apiData['hosting'] ?? false) ? 0.95 : 0.05;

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

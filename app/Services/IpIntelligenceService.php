<?php

namespace App\Services;

class IpIntelligenceService
{
    private GeoLockService $geoLockService;

    public function __construct(GeoLockService $geoLockService)
    {
        $this->geoLockService = $geoLockService;
    }

    public function analyzeIp(string $ip): array
    {
        // 1. Gather baseline ASN and ISP (Mocking external API call)
        $hash = crc32($ip);
        
        $asnList = ['AS14618', 'AS16509', 'AS13335', 'AS16276', 'AS24940', 'AS9999'];
        $ispList = ['Amazon AWS', 'DigitalOcean', 'Cloudflare', 'OVH SAS', 'Hetzner', 'Comcast'];
        
        $detectedAsn = $asnList[$hash % count($asnList)];
        $detectedIsp = $ispList[$hash % count($ispList)];

        // 2. Resolve Geolocation deterministically through the GeoLockService
        $geoResult = $this->geoLockService->resolveAndLockGeolocation($ip, $detectedAsn, $detectedIsp);

        // 3. Generate IP threat signals
        srand($hash); // Deterministic randomness for this IP
        $vpnProb = rand(0, 100) / 100;
        $proxyProb = rand(0, 100) / 100;
        $torProb = rand(0, 20) / 100; // Tor is rarer
        $dcProb = in_array($detectedAsn, ['AS14618', 'AS16509', 'AS13335']) ? 0.95 : rand(0, 50) / 100;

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

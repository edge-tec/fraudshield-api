<?php

namespace App\Services;

use App\Models\IpGeoLock;
use Illuminate\Support\Facades\Cache;

class GeoLockService
{
    // A mock registry of authoritative ASNs mapping to Countries.
    private const ASN_REGISTRY = [
        'AS14618' => ['country' => 'United States', 'region' => 'Virginia', 'city' => 'Ashburn'],
        'AS16509' => ['country' => 'United States', 'region' => 'Washington', 'city' => 'Seattle'],
        'AS13335' => ['country' => 'United States', 'region' => 'California', 'city' => 'San Francisco'],
        'AS16276' => ['country' => 'France', 'region' => 'Île-de-France', 'city' => 'Paris'],
        'AS24940' => ['country' => 'Germany', 'region' => 'Bavaria', 'city' => 'Nuremberg'],
    ];

    public function resolveAndLockGeolocation(string $ip, string $detectedAsn, string $detectedIsp): array
    {
        $cacheKey = "ip_geo:{$ip}";

        // Step 3: CACHE RULE - Before calling any API
        if (Cache::has($cacheKey)) {
            return Cache::get($cacheKey);
        }

        // Step 4: LOCK IMMUTABILITY RULE
        $lockedRecord = IpGeoLock::where('ip', $ip)->first();

        if ($lockedRecord && $lockedRecord->expires_at && $lockedRecord->expires_at->isFuture()) {
            $result = $lockedRecord->toArray();
            $result['locked'] = true;
            Cache::put($cacheKey, $result, $lockedRecord->expires_at);
            return $result;
        }

        // Step 1: ASN-Based Primary Source & Conflict Resolution
        // Step 5: CONFLICT RESOLUTION RULE - ALWAYS choose ASN registry country
        $country = 'Unknown';
        $region = 'Unknown';
        $city = 'Unknown';
        $source = 'UNVERIFIED_FALLBACK';
        $confidence = 0.5;

        if (isset(self::ASN_REGISTRY[$detectedAsn])) {
            $authoritative = self::ASN_REGISTRY[$detectedAsn];
            $country = $authoritative['country'];
            $region = $authoritative['region'];
            $city = $authoritative['city'];
            $source = 'ASN_MAXMIND';
            $confidence = 0.99;
        } else {
            // Simulate fallback to MaxMind / IP2Location
            // For now, generate a stable mock location based on the IP address hash
            $hash = crc32($ip);
            $fallbacks = [
                ['country' => 'United Kingdom', 'region' => 'England', 'city' => 'London', 'source' => 'MAXMIND_GEOIP2', 'conf' => 0.85],
                ['country' => 'Australia', 'region' => 'New South Wales', 'city' => 'Sydney', 'source' => 'IP2LOCATION', 'conf' => 0.75],
                ['country' => 'Japan', 'region' => 'Tokyo', 'city' => 'Tokyo', 'source' => 'MAXMIND_GEOIP2', 'conf' => 0.85],
            ];
            $fallback = $fallbacks[$hash % count($fallbacks)];
            
            $country = $fallback['country'];
            $region = $fallback['region'];
            $city = $fallback['city'];
            $source = $fallback['source'];
            $confidence = $fallback['conf'];
        }

        // Step 2: LOCK GEO RESULT IN DATABASE
        $expiresAt = now()->addDays(30);
        
        $newLock = IpGeoLock::updateOrCreate(
            ['ip' => $ip],
            [
                'country' => $country,
                'region' => $region,
                'city' => $city,
                'asn' => $detectedAsn,
                'isp' => $detectedIsp,
                'source' => $source,
                'confidence' => $confidence,
                'locked_at' => now(),
                'expires_at' => $expiresAt,
            ]
        );

        $result = $newLock->toArray();
        $result['locked'] = true;
        
        Cache::put($cacheKey, $result, $expiresAt);

        return $result;
    }
}

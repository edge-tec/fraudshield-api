<?php

namespace App\Services;

use App\Models\IpGeoLock;
use Illuminate\Support\Facades\Cache;

class GeoLockService
{
    // Removed mock ASN registry

    public function resolveAndLockGeolocation(string $ip, array $apiData): array
    {
        $cacheKey = "ip_geo:{$ip}";

        if (Cache::has($cacheKey)) {
            return Cache::get($cacheKey);
        }

        $lockedRecord = IpGeoLock::where('ip', $ip)->first();

        if ($lockedRecord && $lockedRecord->expires_at && $lockedRecord->expires_at->isFuture()) {
            $result = $lockedRecord->toArray();
            $result['locked'] = true;
            Cache::put($cacheKey, $result, $lockedRecord->expires_at);
            return $result;
        }

        // If no lock exists, use the real API data and lock it
        $country = $apiData['country'] ?? 'Unknown';
        $region = $apiData['region'] ?? 'Unknown';
        $city = $apiData['city'] ?? 'Unknown';
        
        $org = $apiData['org'] ?? 'Unknown';
        $detectedAsn = 'Unknown';
        $detectedIsp = 'Unknown';
        
        if ($org !== 'Unknown') {
            $parts = explode(' ', $org, 2);
            $detectedAsn = $parts[0] ?? 'Unknown';
            $detectedIsp = $parts[1] ?? $org;
        }

        $source = 'IPINFO.IO';
        $confidence = 0.99;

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

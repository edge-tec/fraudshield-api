<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class IpGeoLock extends Model
{
    protected $primaryKey = 'ip';
    public $incrementing = false;
    protected $keyType = 'string';

    protected $fillable = [
        'ip',
        'country',
        'region',
        'city',
        'asn',
        'isp',
        'source',
        'confidence',
        'locked_at',
        'expires_at',
    ];

    protected $casts = [
        'locked_at' => 'datetime',
        'expires_at' => 'datetime',
        'confidence' => 'float',
    ];
}

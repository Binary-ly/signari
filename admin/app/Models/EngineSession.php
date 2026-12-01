<?php

namespace App\Models;

use Illuminate\Support\Carbon;

/**
 * Read model over core_v1.sessions. The view's columns (engine migration 0006):
 *
 * @property-read string $sid
 * @property-read string $org_id
 * @property-read string $user_id
 * @property-read string $acr
 * @property-read list<string> $amr
 * @property-read Carbon $auth_time
 * @property-read Carbon|null $revoked_at
 * @property-read string|null $revocation_reason
 * @property-read Carbon $not_after
 * @property-read string|null $user_agent
 * @property-read string $created_at
 * @property-read bool $is_live
 */
class EngineSession extends ReadModel
{
    protected $table = 'core_v1.sessions';

    protected $primaryKey = 'sid';

    protected $keyType = 'string';

    public $incrementing = false;

    protected $casts = [
        'auth_time' => 'datetime',
        'not_after' => 'datetime',
        'revoked_at' => 'datetime',
        'is_live' => 'boolean',
        'amr' => 'array',
    ];
}

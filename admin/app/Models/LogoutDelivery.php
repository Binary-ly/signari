<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use RuntimeException;

/**
 * Read model over core_v1.logout_deliveries.
 *
 * The answer to "did signing out actually work?" -- a question almost no
 * identity provider can answer about itself. The engine queues a back-channel
 * logout notice for every relying party that saw a session; this is what
 * happened to each one.
 *
 * A `parked` row is not a warning. It is a specific person who believes they
 * signed out of a specific application and did not.
 *
 * The view's columns (engine migration 0124):
 *
 * @property-read int $id
 * @property-read string|null $client_id
 * @property-read string|null $sid
 * @property-read string|null $user_id
 * @property-read string $org_id
 * @property-read string|null $client_name
 * @property-read string|null $backchannel_logout_uri
 * @property-read Carbon $queued_at
 * @property-read Carbon|null $delivered_at
 * @property-read int $attempts
 * @property-read Carbon|null $next_attempt_at
 * @property-read string|null $last_error
 * @property-read string $status
 * @property-read string $age
 */
class LogoutDelivery extends Model
{
    protected $table = 'core_v1.logout_deliveries';

    protected $primaryKey = 'id';

    public $timestamps = false;

    protected $casts = [
        'queued_at' => 'datetime',
        'delivered_at' => 'datetime',
        'next_attempt_at' => 'datetime',
        'attempts' => 'integer',
    ];

    public function save(array $options = []): bool
    {
        throw new RuntimeException(
            'Delivery state belongs to the engine. The console reads it; it does not write it.'
        );
    }

    /** Parked means the retry budget is gone and nobody is coming back to it. */
    public function isParked(): bool
    {
        return $this->status === 'parked';
    }

    /**
     * A relying party with no back-channel endpoint registered cannot be told
     * anything. Worth distinguishing from a delivery that failed: one is a
     * configuration gap, the other is an outage.
     */
    public function isUnreachable(): bool
    {
        return blank($this->backchannel_logout_uri);
    }
}

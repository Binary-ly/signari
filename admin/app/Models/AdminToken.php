<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;
use RuntimeException;

/**
 * Read model over core_v1.admin_tokens.
 *
 * Admin API tokens for this organisation.
 *
 * The secret is never here. It is stored as a SHA-256 and shown once at
 * creation; no path in this system reveals it afterwards.
 *
 * Deployment-wide tokens (org_id NULL) are deliberately NOT visible: listing
 * one for a tenant would disclose that another tenant is reachable with it.
 */
class AdminToken extends Model
{
    protected $table = 'core_v1.admin_tokens';

    protected $primaryKey = 'id';

    public $incrementing = false;

    protected $keyType = 'string';

    public $timestamps = false;

    protected $casts = [
        'created_at' => 'datetime',
        'expires_at' => 'datetime',
        'revoked_at' => 'datetime',
        'last_used_at' => 'datetime',
    ];

    /**
     * The scopes, from the view's text[]. PDO hands a PostgreSQL array over as its text
     * form, {clients:read,users:read}, which the array cast would read as JSON and find
     * nothing in.
     *
     * @return Attribute<list<string>, never>
     */
    protected function scopes(): Attribute
    {
        return Attribute::get(fn (?string $value): array => self::textArray($value));
    }

    /**
     * The elements of a PostgreSQL text[] in its text form: unquoted, or in double quotes
     * with a backslash before a quote or a backslash. An unquoted NULL is a null element,
     * which is no scope, and left out; the word NULL is always written in quotes.
     *
     * @return list<string>
     */
    public static function textArray(?string $literal): array
    {
        if ($literal === null) {
            return [];
        }
        $inner = substr($literal, 1, -1);
        $length = strlen($inner);
        $items = [];
        for ($i = 0; $i < $length; $i++) {
            if ($inner[$i] === '"') {
                $item = '';
                for ($i++; $i < $length && $inner[$i] !== '"'; $i++) {
                    if ($inner[$i] === '\\') {
                        $i++;
                    }
                    $item .= $inner[$i] ?? '';
                }
                $i++;
            } else {
                $end = strpos($inner, ',', $i);
                $end = $end === false ? $length : $end;
                $item = substr($inner, $i, $end - $i);
                $i = $end;
                if ($item === 'NULL') {
                    continue;
                }
            }
            $items[] = $item;
        }

        return $items;
    }

    public function save(array $options = []): bool
    {
        throw new RuntimeException(
            'This is configuration the engine owns. The console reads it; it is '.
            'changed with the signari CLI or through the engine Admin API.'
        );
    }
}

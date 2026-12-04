<?php

namespace Tests\Feature;

use App\Models\User;
use Illuminate\Support\Str;
use Tests\Concerns\SeedsEngineState;
use Tests\TestCase;

/**
 * Each on/off filter narrows its list to the rows it names and leaves out the rest.
 *
 * Filament hands a filter's closure the table's query only when the parameter is
 * named $query. Under any other name it builds a new builder attached to nothing, so
 * the filter shows as applied while the list keeps every row. All six of these
 * filters were written that way, and the Laravel Go console's screens comparison
 * found it: the Go console narrowed and this one did not. Each is checked here by
 * what an operator sees in the list.
 */
class TableFiltersTest extends TestCase
{
    use SeedsEngineState;

    /** @var list<int> */
    private array $outbox = [];

    /** @var list<int> */
    private array $operators = [];

    protected function tearDown(): void
    {
        if ($this->outbox !== []) {
            $this->maintenance()->table('core.outbox')->whereIn('id', $this->outbox)->delete();
        }
        User::query()->whereIn('id', $this->operators)->delete();
        $this->removePlantedEngineState();

        parent::tearDown();
    }

    private function operatorFor(string $orgId): User
    {
        $user = new User;
        $user->name = 'Operator';
        $user->email = 'filters-'.Str::random(10).'@example.test';
        $user->password = bcrypt('irrelevant');
        $user->org_id = $orgId;
        $this->enrol($user)->save();
        $this->operators[] = $user->id;

        return $user;
    }

    /** A client shaped as asked; returns its client_id. */
    private function client(string $orgId, string $type, bool $enabled, ?string $logout): string
    {
        $clientId = 'console-test-'.Str::lower(Str::random(10));
        $this->maintenance()->insert(
            'INSERT INTO core.clients (client_id, org_id, display_name, client_type, client_secret_hash, enabled, backchannel_logout_uri)
             VALUES (?, ?::uuid, ?, ?, ?, ?, ?)',
            [$clientId, $orgId, 'Console test client', $type,
                $type === 'confidential' ? 'fixture-not-a-real-hash' : null, $enabled, $logout]
        );

        return $clientId;
    }

    /** A person planted with plantUser; returns the address the list shows them by. */
    private function person(string $orgId, ?bool $passwordIsCurrent = null, int $passkeys = 0): string
    {
        $id = $this->plantUser($orgId);
        if ($passwordIsCurrent !== null) {
            $this->maintenance()->insert(
                "INSERT INTO core.password_credentials (user_id, org_id, hash, algorithm, is_current)
                 VALUES (?::uuid, ?::uuid, 'fixture-not-a-real-hash', 'bcrypt', ?)",
                [$id, $orgId, $passwordIsCurrent]
            );
        }
        for ($i = 0; $i < $passkeys; $i++) {
            $this->maintenance()->insert(
                "INSERT INTO core.webauthn_credentials (user_id, org_id, credential_id, public_key, rp_id)
                 VALUES (?::uuid, ?::uuid, decode(?, 'hex'), decode(?, 'hex'), 'localhost')",
                [$id, $orgId, bin2hex(random_bytes(32)), bin2hex(random_bytes(77))]
            );
        }

        return $this->maintenance()->selectOne('SELECT email FROM core.users WHERE id = ?::uuid', [$id])->email;
    }

    public function test_each_client_filter_lists_only_the_clients_it_names(): void
    {
        $org = $this->plantOrganisation();
        $endpoint = 'https://rp.example.test/logout';
        $well = $this->client($org, 'confidential', true, $endpoint);
        $disabled = $this->client($org, 'confidential', false, $endpoint);
        // The database refuses a public client that does not require PKCE
        // (clients_public_requires_pkce), so that filter finds nobody: it is checked to
        // say so rather than to list everyone.
        $public = $this->client($org, 'public', true, $endpoint);
        $unreachable = $this->client($org, 'confidential', true, null);
        $all = [$well, $disabled, $public, $unreachable];
        $operator = $this->operatorFor($org);

        $page = $this->actingAs($operator)->get('/admin/engine-clients')->assertOk();
        foreach ($all as $client) {
            $page->assertSee($client);
        }

        foreach (['disabled' => [$disabled], 'no_pkce' => [], 'no_logout' => [$unreachable]] as $filter => $shown) {
            $page = $this->actingAs($operator)->get("/admin/engine-clients?filters[{$filter}][isActive]=1")->assertOk();
            foreach ($all as $client) {
                if (in_array($client, $shown, true)) {
                    $page->assertSee($client);
                } else {
                    $page->assertDontSee($client);
                }
            }
            if ($shown === []) {
                $page->assertSee(__('No clients in scope'));
            }
        }
    }

    public function test_each_user_filter_lists_only_the_people_it_names(): void
    {
        $org = $this->plantOrganisation();
        $plain = $this->person($org);
        $current = $this->person($org, passwordIsCurrent: true);
        $imported = $this->person($org, passwordIsCurrent: false);
        $oneKey = $this->person($org, passkeys: 1);
        $twoKeys = $this->person($org, passkeys: 2);
        $all = [$plain, $current, $imported, $oneKey, $twoKeys];
        $operator = $this->operatorFor($org);

        foreach (['needs_rehash' => $imported, 'passwordless_ready' => $twoKeys] as $filter => $shown) {
            $page = $this->actingAs($operator)->get("/admin/engine-users?filters[{$filter}][isActive]=1")->assertOk();
            foreach ($all as $person) {
                if ($person === $shown) {
                    $page->assertSee($person);
                } else {
                    $page->assertDontSee($person);
                }
            }
        }
    }

    public function test_the_no_endpoint_filter_lists_only_the_notices_with_nowhere_to_go(): void
    {
        $org = $this->plantOrganisation();
        $reachable = $this->client($org, 'confidential', true, 'https://rp.example.test/logout');
        $unreachable = $this->client($org, 'confidential', true, null);
        foreach ([$reachable, $unreachable] as $client) {
            $this->outbox[] = $this->maintenance()->selectOne(
                'INSERT INTO core.outbox (topic, payload, attempts, delivered_at, last_error)
                 VALUES (?, ?::jsonb, 1, NULL, NULL) RETURNING id',
                ['backchannel_logout', json_encode(['client_id' => $client, 'sid' => 'sid-'.Str::random(6)])]
            )->id;
        }
        $operator = $this->operatorFor($org);

        $this->actingAs($operator)->get('/admin/logout-deliveries')->assertOk()
            ->assertSee($reachable)->assertSee($unreachable);
        $this->actingAs($operator)->get('/admin/logout-deliveries?filters[unreachable][isActive]=1')->assertOk()
            ->assertSee($unreachable)->assertDontSee($reachable);
    }
}

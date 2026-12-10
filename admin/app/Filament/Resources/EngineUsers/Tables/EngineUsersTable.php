<?php

namespace App\Filament\Resources\EngineUsers\Tables;

use App\Services\EngineAdminApi;
use App\Services\SignariSignIn;
use Filament\Actions\Action;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TextInput;
use Filament\Notifications\Notification;
use Filament\Tables\Columns\IconColumn;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\Filter;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Carbon;
use RuntimeException;

class EngineUsersTable
{
    public static function configure(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('email')
                    ->label(__('Email'))
                    ->searchable()
                    ->sortable()
                    ->description(fn ($record) => $record->username),

                TextColumn::make('status')
                    ->label(__('Status'))
                    ->badge()
                    ->formatStateUsing(fn (string $state): string => $state === 'pending'
                        ? __('Waiting for approval') : __($state))
                    ->color(fn (string $state): string => match ($state) {
                        'active' => 'success',
                        'deactivated' => 'danger',
                        'locked' => 'warning',
                        'pending' => 'warning',
                        default => 'gray',
                    })
                    ->sortable(),

                TextColumn::make('passkey_count')
                    ->label(__('Passkeys'))
                    ->badge()
                    // Two is the threshold for passwordless, not one: with a
                    // single passkey, losing the device locks the account out.
                    ->color(fn (int $state): string => $state >= 2 ? 'success' : ($state === 1 ? 'warning' : 'gray'))
                    ->tooltip(fn (int $state): string => $state >= 2
                        ? __('Can go passwordless')
                        : __('Needs 2+ passkeys before passwords can be removed'))
                    ->sortable(),

                IconColumn::make('totp_enabled')->label(__('TOTP'))->boolean(),

                // The migration signal. During an import from another provider the
                // number that matters is how many users have NOT yet signed in --
                // each of those is still carrying a foreign hash.
                IconColumn::make('password_is_current')
                    ->label(__('Hash current'))
                    ->boolean()
                    ->tooltip(fn ($record): ?string => $record->needsRehash()
                        ? __('Imported hash, not yet rehashed. Rehashes silently on next sign-in.')
                        : null),

                TextColumn::make('migration_state')
                    ->label(__('Migration'))
                    ->badge()
                    ->formatStateUsing(fn (string $state): string => __($state))
                    ->color(fn (string $state): string => $state === 'pending' ? 'warning' : 'gray')
                    ->toggleable(isToggledHiddenByDefault: true),

                TextColumn::make('created_at')->label(__('Created'))->dateTime()->sortable()
                    ->toggleable(isToggledHiddenByDefault: true),
            ])
            ->filters([
                // The KEYS stay English because they are the stored values the
                // filter matches on; only what an operator reads is translated.
                SelectFilter::make('status')->label(__('Status'))->options([
                    'active' => __('Active'),
                    'deactivated' => __('Deactivated'),
                    'locked' => __('Locked'),
                    // A self-sign-up under a rule that requires approval.
                    'pending' => __('Waiting for approval'),
                ]),

                Filter::make('needs_rehash')
                    ->label(__('Imported hash not yet upgraded'))
                    // $query, by name: Filament hands a filter the table's query only
                    // under that name, and anything else a new, unattached builder.
                    ->query(fn (Builder $query): Builder => $query->where('has_password', true)
                        ->where('password_is_current', false)),

                Filter::make('passwordless_ready')
                    ->label(__('Ready for passwordless (2+ passkeys)'))
                    ->query(fn (Builder $query): Builder => $query->where('passkey_count', '>=', 2)),
            ])
            // No row actions and no bulk actions: every one of them would be a
            // write, and the admin has none. See EngineUserResource.
            ->headerActions([
                self::createUserAction(),
            ])
            ->recordActions([
                self::toggleActiveAction(),
                self::setPasswordAction(),
                self::removeFactorAction(),
                self::sendPasskeyLinkAction(),
                self::exportAction(),
                self::eraseAction(),
            ])
            ->toolbarActions([])
            ->defaultSort('created_at', 'desc')
            ->emptyStateHeading(__('No users in scope'))
            ->emptyStateDescription(
                __('Rows are scoped to your organisation by PostgreSQL row-level security. An empty table means no organisation context, not an empty database.')
            );
    }

    /**
     * Create a user.
     *
     * The password field is deliberately OPTIONAL and empty by default. Inviting
     * somebody without a password means they set their own through recovery, and
     * nobody has to invent a credential on their behalf and then send it to them
     * over a channel neither of them chose.
     */
    private static function createUserAction(): Action
    {
        return Action::make('createUser')
            ->label(__('New user'))
            ->icon('heroicon-m-user-plus')
            ->schema([
                TextInput::make('email')->email()->label(__('Email'))
                    ->helperText(__('Email or username is required.')),
                TextInput::make('username')->label(__('Username')),
                TextInput::make('password')->password()->revealable()->minLength(8)
                    ->label(__('Password (optional)'))
                    ->helperText(__('Leave blank to invite them: they set their own via recovery.')),
            ])
            ->action(function (array $data, $livewire): void {
                // The organisation comes from the OPERATOR's own record, never
                // from the form. A tenant selector the caller can set is not a
                // tenant boundary -- the same rule ScopeToOrganisation enforces.
                $orgId = auth()->user()?->org_id;
                if (blank($orgId)) {
                    Notification::make()->title(__('You are not assigned to an organisation'))
                        ->body(__('An operator with no organisation cannot create users in one.'))
                        ->danger()->send();

                    return;
                }
                try {
                    EngineAdminApi::fromConfig()->asOf($livewire->renderedConfigVersion ?? null)->createUser(
                        $orgId, $data['email'] ?? null, $data['username'] ?? null,
                        filled($data['password'] ?? null) ? $data['password'] : null
                    );
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('User not created'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return;
                }
                Notification::make()->title(__('User created'))->success()->send();
            });
    }

    /**
     * Deactivating ends every session. The count is reported because "deactivated"
     * without it leaves an operator wondering whether the person is still signed
     * in somewhere -- which, in most identity systems, they are.
     */
    private static function toggleActiveAction(): Action
    {
        // A pending account is a self-sign-up waiting for approval: activating
        // it approves it, and the engine emails the person that they can sign in.
        return Action::make('toggleActive')
            ->label(fn ($record): string => match ($record->status) {
                'active' => __('Deactivate'),
                'pending' => __('Approve'),
                default => __('Reactivate'),
            })
            ->icon(fn ($record): string => $record->status === 'active'
                ? 'heroicon-m-no-symbol' : 'heroicon-m-check-circle')
            ->color(fn ($record): string => $record->status === 'active' ? 'danger' : 'success')
            ->requiresConfirmation()
            ->modalDescription(fn ($record): string => match ($record->status) {
                'active' => __('They will be signed out of every application immediately, not just prevented from signing in again.'),
                'pending' => __('They signed up themselves. Approved, they can sign in, and they are told so by email.'),
                default => __('They will be able to sign in again. Existing sessions were already ended and do not come back.'),
            })
            ->action(function ($record, $livewire): void {
                try {
                    // Held to the page the operator confirmed from: a person
                    // somebody else deactivated since is not reactivated unseen.
                    $r = EngineAdminApi::fromConfig()
                        ->asOf($livewire->renderedConfigVersion ?? null)
                        ->setUserActive($record->id, $record->status !== 'active');
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('Nothing was changed'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return;
                }
                $ended = (int) ($r['sessions_ended'] ?? 0);
                Notification::make()
                    ->title(match ($record->status) {
                        'active' => __('User deactivated'),
                        'pending' => __('User approved'),
                        default => __('User reactivated'),
                    })
                    // trans_choice, not "session(s)": the same defect the
                    // front-channel logout page had, and wrong in English at one.
                    ->body($ended > 0 ? self::endedSessions($ended) : __('No sessions were open.'))
                    ->success()->send();
            });
    }

    /**
     * Remove a sign-in method, for somebody whose phone or key is lost.
     *
     * The choices are the engine's own listing, read when the form opens: what
     * each method IS, never what it holds. A passkey is chosen by its id, since
     * a person may hold several. The engine ends every session they hold and
     * tells them by email and a verified number; their next sign-in enrols a new
     * method where a flow requires one.
     */
    private static function removeFactorAction(): Action
    {
        return Action::make('removeFactor')
            ->label(__('Remove a sign-in method'))
            ->icon('heroicon-m-shield-exclamation')
            ->color('danger')
            ->requiresConfirmation()
            ->modalDescription(__('Every session they hold is ended, and they are told by email and a verified number.'))
            ->schema([
                Select::make('factor')->label(__('Sign-in method'))->required()
                    ->options(fn ($record): array => self::factorOptions($record->id)),
            ])
            ->action(function ($record, array $data, $livewire): void {
                [$kind, $id] = array_pad(explode(':', (string) $data['factor'], 2), 2, null);
                try {
                    $r = EngineAdminApi::fromConfig()->asOf($livewire->renderedConfigVersion ?? null)
                        ->removeUserFactor($record->id, $kind, $id);
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('Nothing was removed'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return;
                }
                Notification::make()->title(__('Sign-in method removed'))
                    ->body(self::endedSessions((int) ($r['sessions_ended'] ?? 0)))
                    ->success()->send();
            });
    }

    /**
     * Email a link that registers one passkey with no session: for somebody
     * invited without a password, or whose only way in is lost. Offered only
     * where the engine would send it, an active account with an address. The
     * link's token never reaches the console; the engine mints it as it sends
     * the email.
     */
    /**
     * Erasure cannot be undone, so it asks for the address as well as a yes, and it
     * has a scope of its own: somebody who may manage people may not thereby erase
     * them. It is offered once the person is no longer active: the engine does not
     * end an active account by omission, so Deactivate is the first of two steps.
     */
    private static function eraseAction(): Action
    {
        return Action::make('erase')
            ->label(__('Erase'))
            ->icon('heroicon-m-trash')
            ->color('danger')
            ->visible(fn ($record): bool => SignariSignIn::may('subjects:erase') && $record->status !== 'active')
            ->modalDescription(__('Their key is destroyed, their sessions end and their account goes. This cannot be undone. The audit trail stays, naming them only by id.'))
            ->schema([TextInput::make('confirm')->label(__('Type their email to confirm'))->required()])
            ->action(function (array $data, $record, $livewire): void {
                if ($data['confirm'] !== (string) $record->email) {
                    Notification::make()->title(__('Nothing was changed'))->body(__('That is not their address.'))
                        ->danger()->send();

                    return;
                }
                try {
                    EngineAdminApi::fromConfig()->asOf($livewire->renderedConfigVersion ?? null)->eraseSubject($record->id);
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('Nothing was changed'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return;
                }
                Notification::make()->title(__('Person erased'))->success()->send();
            });
    }

    /**
     * Everything kept about the person, for a request to see their data or take it
     * elsewhere: the engine's export document, downloaded as it was sent. It has a scope
     * of its own, since somebody who may manage people may not thereby carry their data
     * off, and the engine records the export against the token and the operator. The
     * file is named by the person's id, not their address, since it lands in a folder of
     * downloads.
     */
    private static function exportAction(): Action
    {
        return Action::make('export')
            ->label(__('Export their data'))
            ->icon('heroicon-m-arrow-down-tray')
            ->visible(fn (): bool => SignariSignIn::may('subjects:export'))
            ->requiresConfirmation()
            ->modalDescription(__('A file of everything kept about them is downloaded to this computer, every password and secret left out. The engine records that you took it.'))
            ->action(function ($record) {
                try {
                    $document = EngineAdminApi::fromConfig()->exportSubject($record->id);
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('Nothing was exported'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return null;
                }

                return response()->streamDownload(function () use ($document): void {
                    echo $document;
                }, 'subject-'.$record->id.'.json', [
                    'Content-Type' => 'application/json',
                    'Cache-Control' => 'no-store',
                ]);
            });
    }

    private static function sendPasskeyLinkAction(): Action
    {
        return Action::make('sendPasskeyLink')
            ->label(__('Email a passkey link'))
            ->icon('heroicon-m-envelope')
            ->visible(fn ($record): bool => $record->status === 'active' && filled($record->email))
            ->requiresConfirmation()
            ->modalDescription(__('They are emailed a link that adds one passkey to their account. It works once, for a day, and any earlier link stops working.'))
            ->action(function ($record, $livewire): void {
                try {
                    $r = EngineAdminApi::fromConfig()->asOf($livewire->renderedConfigVersion ?? null)
                        ->sendPasskeyLink($record->id);
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('No link was sent'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return;
                }
                Notification::make()->title(__('Passkey link on its way'))
                    ->body(__('It works until :when UTC.', [
                        'when' => Carbon::parse((string) ($r['expires_at'] ?? 'now'))->utc()->format('j F Y, H:i'),
                    ]))
                    ->success()->send();
            });
    }

    /**
     * The methods to choose from, keyed `kind` or `kind:id`. Empty when the
     * engine cannot be read, which the form shows as nothing to pick rather
     * than a guess.
     *
     * @return array<string, string>
     */
    private static function factorOptions(string $userId): array
    {
        try {
            $listing = EngineAdminApi::fromConfig()->userFactors($userId);
        } catch (RuntimeException) {
            return [];
        }
        $names = [
            'totp' => __('Authenticator app'),
            'email_otp' => __('Email codes'),
            'sms_otp' => __('Text message codes'),
            'duo' => __('Duo'),
            'webauthn' => __('Passkey or security key'),
        ];
        $out = [];
        foreach ($listing['factors'] ?? [] as $f) {
            $type = (string) ($f['type'] ?? '');
            if (! isset($names[$type])) {
                continue;
            }
            $id = (string) ($f['id'] ?? '');
            $label = $names[$type].(($f['label'] ?? '') !== '' ? ' — '.$f['label'] : '');
            if (! empty($f['disabled'])) {
                $label .= ' ('.__('switched off').')';
            }
            $out[$id !== '' ? $type.':'.$id : $type] = $label;
        }
        if ((int) ($listing['recovery_codes_unused'] ?? 0) > 0 || ! empty($listing['recovery_codes_disabled'])) {
            $out['recovery'] = __('Recovery codes');
        }

        return $out;
    }

    private static function setPasswordAction(): Action
    {
        return Action::make('setPassword')
            ->label(__('Set password'))
            ->icon('heroicon-m-key')
            ->requiresConfirmation()
            ->modalDescription(__('Every existing session is ended: they all predate this credential.'))
            ->schema([
                TextInput::make('password')->label(__('Password'))
                    ->password()->revealable()->required()->minLength(8),
            ])
            ->action(function ($record, array $data, $livewire): void {
                try {
                    $r = EngineAdminApi::fromConfig()->asOf($livewire->renderedConfigVersion ?? null)
                        ->setUserPassword($record->id, $data['password']);
                } catch (RuntimeException $e) {
                    Notification::make()->title(__('Password not changed'))->body($e->getMessage())
                        ->danger()->persistent()->send();

                    return;
                }
                Notification::make()->title(__('Password set'))
                    ->body(self::endedSessions((int) ($r['sessions_ended'] ?? 0)))
                    ->success()->send();
            });
    }

    /** How many sessions were ended, in a form that reads correctly at one. */
    private static function endedSessions(int $n): string
    {
        return trans_choice('{0}No sessions were open.|{1}:count session ended.|[2,*]:count sessions ended.',
            $n, ['count' => $n]);
    }
}

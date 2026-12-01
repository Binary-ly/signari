<?php

namespace App\Filament\Resources\EngineClients;

use App\Filament\Resources\EngineClients\Pages\ListEngineClients;
use App\Filament\Resources\EngineClients\Tables\EngineClientsTable;
use App\Models\EngineClient;
use App\Services\SignariSignIn;
use BackedEnum;
use Filament\Resources\Resource;
use Filament\Support\Icons\Heroicon;
use Filament\Tables\Table;

class EngineClientResource extends Resource
{
    protected static ?string $model = EngineClient::class;

    /** What an operator signed in through Signari needs to see this screen. */
    public static function canViewAny(): bool
    {
        return SignariSignIn::may('clients:read');
    }

    protected static string|BackedEnum|null $navigationIcon = Heroicon::OutlinedCubeTransparent;

    // Accessors rather than static properties: PHP cannot call __() in a
    // property initialiser. See AccessPolicyResource.

    public static function getModelLabel(): string
    {
        return __('client');
    }

    public static function getNavigationLabel(): string
    {
        return __('Clients');
    }

    // Without it Filament pluralises the translated singular with an English
    // rule, and the Arabic page title read "عميلs".
    public static function getPluralModelLabel(): string
    {
        return __('Clients');
    }

    protected static ?int $navigationSort = 2;

    protected static ?string $recordTitleAttribute = 'client_id';

    public static function table(Table $table): Table
    {
        return EngineClientsTable::configure($table);
    }

    public static function getPages(): array
    {
        return ['index' => ListEngineClients::route('/')];
    }

    public static function canCreate(): bool
    {
        return false;
    }

    public static function canEdit($record): bool
    {
        return false;
    }

    public static function canDelete($record): bool
    {
        return false;
    }

    public static function canDeleteAny(): bool
    {
        return false;
    }
}

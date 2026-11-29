<?php

namespace App\Providers\Filament;

use App\Filament\AvatarProviders\InitialsAvatarProvider;
use App\Http\Middleware\NegotiateLocale;
use App\Http\Middleware\ScopeToOrganisation;
use Filament\Auth\MultiFactor\App\AppAuthentication;
use Filament\Http\Middleware\Authenticate;
use Filament\Http\Middleware\AuthenticateSession;
use Filament\Http\Middleware\DisableBladeIconComponents;
use Filament\FontProviders\LocalFontProvider;
use Filament\Http\Middleware\DispatchServingFilamentEvent;
use Filament\Pages\Dashboard;
use Filament\Panel;
use Filament\PanelProvider;
use Filament\Support\Colors\Color;
use Filament\Widgets\AccountWidget;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\View\Middleware\ShareErrorsFromSession;

class AdminPanelProvider extends PanelProvider
{
    public function panel(Panel $panel): Panel
    {
        return $panel
            ->default()
            ->id('admin')
            ->path('admin')
            ->login()
            /*
             * A second factor, required of every operator. The console signed
             * in with a password alone, and whoever holds that password can
             * disable clients, end sessions and read every user in the
             * organisation. An operator without one is sent to set it up before
             * any other page. Recovery codes so a lost phone is not a call to
             * whoever can reach the database.
             *
             * Enrolment happens at the first sign-in after this, so whoever
             * holds an unenrolled operator's password then can enrol. Signing
             * in through Signari itself, with its own factors, is the intended
             * replacement.
             */
            ->multiFactorAuthentication([
                AppAuthentication::make()->recoverable(),
            ], isRequired: true)
            ->brandName('Signari')
            /*
             * The drawn wordmark, not the name set in a font: the identity's
             * mark is outlined paths and renders the same with no font at all.
             * Same-origin files, so the policy's img-src 'self' admits them.
             * The dark file is the reversed drawing, 3% lighter for light on
             * dark. 2.25rem tall makes it 107px wide, above the 100px minimum.
             */
            ->brandLogo(asset('brand/signari-wordmark-positive.svg'))
            ->darkModeBrandLogo(asset('brand/signari-wordmark-reversed.svg'))
            ->brandLogoHeight('2.25rem')
            ->favicon(asset('favicon.svg'))
            /*
             * The identity's typeface, served from this deployment.
             *
             * LocalFontProvider, not the default: Filament's default provider
             * resolves a font name against the Bunny Fonts CDN, which would put
             * a third-party request on the console's sign-in page. Nothing an
             * operator signs in through should tell somebody else that they
             * did. public/fonts/ibm-plex-sans/index.css says the rest.
             *
             * The regular Latin1 file is preloaded because it is needed for the
             * first paint of every page; the other subsets are not, because
             * unicode-range means most deployments never fetch them at all.
             */
            ->font(
                'IBM Plex Sans',
                url: asset('fonts/ibm-plex-sans/index.css'),
                provider: LocalFontProvider::class,
                preload: [asset('fonts/ibm-plex-sans/IBMPlexSans-Regular-Latin1.woff2')],
            )
            // Drawn here, for the same reason: the default sent each operator's
            // initials to ui-avatars.com on every screen with a user menu.
            ->defaultAvatarProvider(InitialsAvatarProvider::class)
            /*
             * The identity's palette, so the console and the pages people sign
             * in through are recognisably the same product. An operator moves
             * between them constantly -- a client configured here is a consent
             * screen there -- and two palettes read as two systems.
             *
             * primary is ink (#0e1013), as the engine's buttons and links are:
             * the identity keeps its one red for the mark and for destructive
             * actions, so red is danger here and nowhere else. gray is Zinc,
             * named explicitly rather than left to a default that could change:
             * its neutral, barely cool greys sit closest to the identity's own.
             */
            ->colors([
                'primary' => Color::hex('#0e1013'),
                'danger' => Color::hex('#c8102e'),
                'gray' => Color::Zinc,
            ])
            ->discoverResources(in: app_path('Filament/Resources'), for: 'App\Filament\Resources')
            ->discoverPages(in: app_path('Filament/Pages'), for: 'App\Filament\Pages')
            ->pages([
                Dashboard::class,
            ])
            ->discoverWidgets(in: app_path('Filament/Widgets'), for: 'App\Filament\Widgets')
            /*
             * FilamentInfoWidget is deliberately not here. It is the framework's
             * own panel -- its wordmark, its version, links to its docs and its
             * GitHub -- and it was the largest thing on an operator's dashboard.
             *
             * Whose product this is matters more here than on most screens: the
             * console is where somebody decides whether a sign-in page asking
             * for their password is really ours.
             */
            ->widgets([
                AccountWidget::class,
            ])
            ->middleware([
                /*
                 * Before anything renders, so every label, notification and
                 * validation message in the request is resolved in one
                 * language. Registered in the outer stack rather than
                 * authMiddleware because the SIGN-IN page needs it too, and
                 * that page is reached by definition without a session.
                 */
                NegotiateLocale::class,
                EncryptCookies::class,
                AddQueuedCookiesToResponse::class,
                StartSession::class,
                AuthenticateSession::class,
                ShareErrorsFromSession::class,
                PreventRequestForgery::class,
                SubstituteBindings::class,
                DisableBladeIconComponents::class,
                DispatchServingFilamentEvent::class,
            ])
            /*
             * authMiddleware, not middleware. ScopeToOrganisation resolves the
             * organisation from $request->user(), which is only populated once
             * Authenticate has run -- registered in the outer stack it would find
             * null on every request, set no context, and leave the console
             * permanently empty while looking correctly wired.
             *
             * Order matters within this list too: it must come after Authenticate.
             */
            ->authMiddleware([
                Authenticate::class,
                ScopeToOrganisation::class,
            ]);
    }
}

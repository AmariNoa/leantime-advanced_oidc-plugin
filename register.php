<?php

/**
 * AdvancedOidc — plugin entry point.
 *
 * Injects a custom "Sign in" button into the Leantime login page that starts
 * this plugin's own OIDC authorization-code flow (/advancedOidc/login), and
 * registers the plugin's translations. The button is wired onto the login
 * template's `beforeRegcontentClose` event, which fires OUTSIDE the
 * `@if($oidcEnabled)` block (login.blade.php) — so the button still renders
 * when the operator disables core OIDC with LEAN_OIDC_ENABLE=false. That is the
 * intended deployment: core OIDC off (its email-only, sub-less, role-blind
 * flow), this plugin's verified + role-gated flow on.
 *
 * The plugin must be deployed into app/Plugins/AdvancedOidc/ so its namespace
 * resolves to Leantime\Plugins\AdvancedOidc and its routes to /advancedOidc/*.
 *
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc;

use Leantime\Core\Events\EventDispatcher;
use Leantime\Domain\Plugins\Services\Registration;

// Render the custom login button on the login page. `beforeRegcontentClose`
// fires at the bottom of the login form area regardless of $oidcEnabled, so the
// button coexists with core OIDC being disabled.
EventDispatcher::add_event_listener(
    'leantime.domain.auth.templates.login.beforeRegcontentClose',
    function ($payload = null): void {
        app()->make(Services\LoginButton::class)->render();
    }
);

// Make the login + callback routes reachable without an existing session. The
// AuthCheck middleware only lets anonymous requests through for routes in its
// `publicActions` list (which already includes core `oidc.login`/`oidc.callback`)
// and exposes that list via a filter. Without this, /advancedOidc/login would
// bounce an unauthenticated user to /auth/login before the flow could start.
//
// The filter is dispatched from AuthCheck::__construct, so its fully-qualified
// name carries the class context AND the dispatching function — observed as
// `leantime.core.middleware.authcheck.__construct.publicActions`. We match it
// with a wildcard on the function segment (robust to that trace detail) rather
// than the bare `publicActions`, which does NOT match the qualified name.
//
// NOTE: for this to apply reliably the plugin MUST be loaded as a system plugin
// via LEAN_PLUGINS (see README). AuthCheck runs very early; only system plugins'
// register.php is included early enough (and on every request) for this filter
// to be registered before the middleware reads the list.
EventDispatcher::add_filter_listener(
    'leantime.core.middleware.authcheck.*publicActions',
    function ($publicActions, $params = []) {
        if (is_array($publicActions)) {
            $publicActions[] = 'advancedOidc.login';
            $publicActions[] = 'advancedOidc.callback';
        }

        return $publicActions;
    }
);

// On authenticated pages, repoint the topbar "Logout" link to this plugin's
// OIDC-aware logout route — but only for sessions established via OIDC (the
// injector gates on the session flag server-side). Hooked on a loginInfo (user
// menu) template event that fires just after the logout link is rendered. The
// dispatched event name carries the compiled partial's path, so we match it with
// a wildcard rather than guessing the exact context segment.
EventDispatcher::add_event_listener(
    '*beforeUserinfoDropdownMenuClose',
    function ($payload = null): void {
        app()->make(Services\LogoutPage::class)->injectLinkRewrite();
    }
);

// Register the plugin's translations (Language/en-US.ini + ja-JP.ini) via the
// official plugin Registration API. registerLanguageFiles() auto-discovers the
// locale .ini files and, on the `pluginsEvents` hook, merges them into the live
// language table. This is cache-safe: it re-applies on every request after
// Localization has built the core table — unlike the `language_files` filter,
// which only runs on a language-cache miss and so gets bypassed whenever the
// shared installation cache is already warm.
$registration = new Registration(basename(__DIR__));
$registration->registerLanguageFiles();

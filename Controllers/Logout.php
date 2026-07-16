<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Controllers;

use Leantime\Core\Controller\Controller;
use Leantime\Plugins\AdvancedOidc\Services\AdvancedOidc as AdvancedOidcService;
use Leantime\Plugins\AdvancedOidc\Services\LogoutPage;
use Symfony\Component\HttpFoundation\Response;

/**
 * /advancedOidc/logout — OIDC-aware logout for sessions established via this
 * plugin's flow. The topbar logout link is rewritten to here (only for OIDC
 * sessions; see register.php). Authenticated route — reached while still logged
 * in, so it can read the session and offer single logout.
 *
 *   GET /advancedOidc/logout         → confirmation page ("also sign out of SSO?")
 *   GET /advancedOidc/logout?sso=1    → Leantime logout + IdP RP-initiated logout
 *   GET /advancedOidc/logout?sso=0    → Leantime logout only
 *
 * Falls back to a plain local logout when the session is not OIDC-established or
 * the IdP exposes no end-session endpoint (nothing to confirm).
 */
class Logout extends Controller
{
    private AdvancedOidcService $service;

    public function init(): void
    {
        $this->service = app()->make(AdvancedOidcService::class);
    }

    public function get(array $params): Response
    {
        // Nothing to confirm: not an OIDC session, or the IdP has no end-session
        // endpoint. Behave like the core logout.
        if (! $this->service->isOidcSession() || ! $this->service->canSingleLogout()) {
            return $this->service->logout(false);
        }

        $choice = $params['sso'] ?? null;
        if ($choice === '1') {
            return $this->service->logout(true);
        }
        if ($choice === '0') {
            return $this->service->logout(false);
        }

        // No choice yet — show the confirmation page.
        return new Response(app()->make(LogoutPage::class)->renderConfirm());
    }
}

<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Controllers;

use Illuminate\Support\Facades\Log;
use Leantime\Core\Controller\Controller;
use Leantime\Core\Controller\Frontcontroller;
use Leantime\Plugins\AdvancedOidc\Services\AdvancedOidc as AdvancedOidcService;
use Symfony\Component\HttpFoundation\Response;

/**
 * /advancedOidc/login — start the OIDC authorization-code flow.
 *
 * Builds the IdP authorize URL (stashing state + nonce in session) and
 * redirects. On a configuration/discovery failure the user is sent back to the
 * standard login page with a notification.
 */
class Login extends Controller
{
    private AdvancedOidcService $service;

    public function init(): void
    {
        $this->service = app()->make(AdvancedOidcService::class);
    }

    public function get(array $params): Response
    {
        try {
            $loginUrl = $this->service->buildLoginUrl();
            if ($loginUrl !== '') {
                return Frontcontroller::redirect($loginUrl, 302);
            }
        } catch (\Throwable $e) {
            Log::error($e);
        }

        $this->tpl->setNotification(__('advancedOidc.error.notConfigured'), 'error');

        return Frontcontroller::redirect(BASE_URL.'/auth/login');
    }
}

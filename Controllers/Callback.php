<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Controllers;

use Leantime\Core\Controller\Controller;
use Leantime\Core\Controller\Frontcontroller;
use Leantime\Plugins\AdvancedOidc\Services\AdvancedOidc as AdvancedOidcService;
use Symfony\Component\HttpFoundation\Response;

/**
 * /advancedOidc/callback — IdP redirect target.
 *
 * Delegates the whole verify -> role-gate -> resolve/provision -> set-session
 * flow to the service. Any failure is fail-closed: the exception message
 * becomes a login-page notification and the user is sent back to /auth/login
 * (never signed in).
 */
class Callback extends Controller
{
    private AdvancedOidcService $service;

    public function init(): void
    {
        $this->service = app()->make(AdvancedOidcService::class);
    }

    public function get(array $params): Response
    {
        $code = (string) ($params['code'] ?? '');
        $state = (string) ($params['state'] ?? '');

        try {
            return $this->service->handleCallback($code, $state);
        } catch (\Throwable $e) {
            $this->tpl->setNotification($e->getMessage(), 'error', 'advancedOidc_error');

            return Frontcontroller::redirect(BASE_URL.'/auth/login');
        }
    }
}

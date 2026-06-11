<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Services;

/**
 * Renders the custom SSO button on the login page, echoed inline via the
 * login template's `beforeRegcontentClose` event (see register.php). The markup
 * mirrors core's OIDC button (a full-width primary button under an "or login
 * with" divider) so it sits naturally on the page even when core OIDC is off.
 *
 * Strings come from the plugin's Language/*.ini via __().
 */
class LoginButton
{
    private function e(?string $v): string
    {
        return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
    }

    public function render(): void
    {
        $url = rtrim(BASE_URL, '/').'/advancedOidc/login';

        echo '<div class="advancedOidcLogin">';
        echo '<div style="margin-top:20px; border-bottom:1px solid #ccc; width:100%; height:10px; overflow:visible; text-align:center; margin-bottom:40px;">';
        echo '<p style="text-align:center; display:inline-block; background:var(--secondary-background); padding:0px 5px;">'
            .$this->e(__('advancedOidc.login.divider')).'</p>';
        echo '</div>';
        echo '<a href="'.$this->e($url).'" style="width:100%;" class="btn btn-primary">'
            .$this->e(__('advancedOidc.login.button')).'</a>';
        echo '</div>';
    }
}

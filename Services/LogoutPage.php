<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Services;

use Leantime\Core\Language;

/**
 * UI for the OIDC-aware logout:
 *  - renderConfirm() builds the self-contained "also sign out of SSO?" page
 *    returned by Controllers\Logout;
 *  - injectLinkRewrite() echoes a tiny script (only for OIDC sessions) that
 *    repoints the topbar logout link to /advancedOidc/logout — wired on a
 *    loginInfo template event in register.php.
 *
 * The confirmation page is intentionally self-contained (no theme/layout
 * dependency): it is a brief interstitial shown once on logout. Strings come
 * from the plugin's Language/*.ini via __().
 */
class LogoutPage
{
    private function e(?string $v): string
    {
        return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');
    }

    /**
     * Merge this plugin's strings for the ACTIVE display locale into the Language
     * service so __() localizes this page even when session('usersettings.language')
     * is unset (the condition the core plugin-language merge requires). en-US is
     * always present (core merges it), so we only add the active locale's overrides
     * when we ship a file for it. Returns the resolved locale.
     */
    private function ensurePluginLanguageForActiveLocale(): string
    {
        $language = app()->make(Language::class);
        $locale = $language->getCurrentLanguage();

        $file = __DIR__.'/../Language/'.basename($locale).'.ini';
        if ($locale !== 'en-US' && is_file($file)) {
            $strings = parse_ini_file($file, false);
            if (is_array($strings)) {
                $language->mergeLanguageArray($strings);
            }
        }

        return $locale;
    }

    /** Repoint the topbar logout link to this plugin's route, OIDC sessions only. */
    public function injectLinkRewrite(): void
    {
        if (! session('advancedOidc.viaOidc')) {
            return;
        }

        $url = rtrim(BASE_URL, '/').'/advancedOidc/logout';

        // Rewrite the core logout anchor (and opt it out of HTMX boosting so the
        // confirmation page loads as a full navigation).
        echo '<script>(function(){var a=document.querySelector("a[href$=\'/auth/logout\']");'
            .'if(a){a.setAttribute("href",'.json_encode($url, JSON_UNESCAPED_SLASHES).');'
            .'a.setAttribute("hx-boost","false");}})();</script>';
    }

    /** Self-contained confirmation page with two choices. */
    public function renderConfirm(): string
    {
        $base = rtrim(BASE_URL, '/');
        $both = $this->e($base.'/advancedOidc/logout?sso=1');
        $only = $this->e($base.'/advancedOidc/logout?sso=0');

        // Localize for the ACTIVE display locale. The core plugin-language merge
        // keys off session('usersettings.language'), which is empty for users
        // whose language comes from a cookie / company default / Accept-Language
        // rather than a saved setting — so without this the page would stay en-US
        // while the rest of the UI is localized.
        $locale = $this->ensurePluginLanguageForActiveLocale();

        $title = $this->e(__('advancedOidc.logout.title'));
        $question = $this->e(__('advancedOidc.logout.question'));
        $labelBoth = $this->e(__('advancedOidc.logout.ssoToo'));
        $labelOnly = $this->e(__('advancedOidc.logout.leantimeOnly'));

        // [ADVOIDC-DBG temporary]
        $dbg = $this->e('DBG locale=['.$locale.']');

        $css = 'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;'
            .'font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f4f5f7;color:#2b2b2b}'
            .'.card{background:#fff;max-width:420px;width:90%;padding:32px;border-radius:10px;'
            .'box-shadow:0 6px 24px rgba(0,0,0,.12);text-align:center}'
            .'h1{font-size:20px;margin:0 0 12px}p{margin:0 0 24px;color:#555}'
            .'.btn{display:block;width:100%;box-sizing:border-box;padding:12px 16px;margin:8px 0;border-radius:6px;'
            .'text-decoration:none;font-weight:600}'
            .'.primary{background:#1b9af7;color:#fff}.secondary{background:#eceef0;color:#2b2b2b}';

        return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            .'<meta name="viewport" content="width=device-width, initial-scale=1">'
            .'<title>'.$title.'</title><style>'.$css.'</style></head><body>'
            .'<div class="card"><h1>'.$title.'</h1><p>'.$question.'</p>'
            .'<p style="font-size:11px;color:#999">'.$dbg.'</p>'
            .'<a class="btn primary" href="'.$both.'">'.$labelBoth.'</a>'
            .'<a class="btn secondary" href="'.$only.'">'.$labelOnly.'</a>'
            .'</div></body></html>';
    }
}

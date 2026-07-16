<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Services;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Leantime\Core\Configuration\Environment;
use Leantime\Core\Controller\Frontcontroller;
use Leantime\Domain\Auth\Models\Roles;
use Leantime\Domain\Auth\Services\Auth;
use Leantime\Domain\Users\Repositories\Users as UserRepository;
use Leantime\Plugins\AdvancedOidc\Repositories\OidcLinks;
use Symfony\Component\HttpFoundation\Response;

/**
 * Self-hosted OIDC authorization-code login for Leantime.
 *
 * Replaces core OIDC (Domain/Oidc), which matches on email only, never stores
 * the IdP subject, and ignores IdP roles. This flow instead:
 *   1. verifies the ID token (signature/issuer/aud/exp/nonce via TokenVerifier)
 *      and requires email_verified — anything unverifiable is rejected;
 *   2. gates login on a configurable set of IdP roles (fail-closed);
 *   3. matches the user by the immutable `sub`, learning the link from email on
 *      first sight (§E) and optionally auto-provisioning a new user (§F);
 *   4. establishes the Leantime session.
 *
 * Connection settings reuse Leantime's core oidc* config (provider/client/
 * secret/scopes/createUser/defaultRole/field maps) so a single set of values
 * drives both. Plugin-specific knobs use IdP-agnostic OIDC_AUTH_* env vars (no
 * vendor name baked in) so the plugin can target IdPs other than Keycloak.
 *
 * Methods annotated @api are callable over JSON-RPC as
 * leantime.rpc.AdvancedOidc.AdvancedOidc.<method>. The only such method here is
 * the admin-gated reverse lookup resolveLeantimeUserBySubject(); the subject->
 * user mapping must never be enumerable by an arbitrary API key.
 */
class AdvancedOidc
{
    /** Per-request memo of the discovered {auth,token,jwks} endpoints. */
    private static ?array $endpoints = null;

    public function __construct(
        private Environment $config,
        private Auth $authService,
        private UserRepository $userRepo,
        private OidcLinks $links,
    ) {}

    // --- Plugin lifecycle -------------------------------------------------

    public function install(): void
    {
        $this->links->ensureSchema();
    }

    public function uninstall(): void
    {
        // Keep link data by default; uncomment to drop the table on uninstall.
        // $this->links->dropSchema();
    }

    // --- Public API (JSON-RPC) -------------------------------------------

    /**
     * Reverse lookup for the core orchestrator: OIDC subject -> Leantime userId
     * (null if unlinked). ADMIN ONLY — the subject<->user mapping must not be
     * exposed to arbitrary API keys, so this is the sole @api entry point. The
     * calling (API-key) user must be an admin. Contract owner: Amari Synapse
     * Orchestrator (docs/keycloak-fe-auth.md §C).
     *
     * @api
     */
    public function resolveLeantimeUserBySubject(string $subject): ?int
    {
        if (! Auth::userIsAtLeast(Roles::$admin)) {
            throw new \Exception('Not authorized to resolve OIDC links.');
        }

        return $this->links->getUserIdBySubject($subject);
    }

    // --- Authorization-code flow (called from Controllers) ----------------

    /**
     * Build the IdP authorize URL and stash the CSRF state + nonce in session.
     * Returns '' when the plugin is not configured (no client id / no authorize
     * endpoint discoverable).
     */
    public function buildLoginUrl(): string
    {
        $clientId = $this->str('oidcClientId');
        if ($clientId === '') {
            return '';
        }

        $authUrl = $this->endpoints()['auth'] ?? '';
        if ($authUrl === '') {
            return '';
        }

        $state = bin2hex(random_bytes(16));
        $nonce = bin2hex(random_bytes(16));
        session(['advancedOidc.oauthState' => $state]);
        session(['advancedOidc.oauthNonce' => $nonce]);
        // Force immediate session save: Leantime core's StartSession middleware
        // persists changes lazily via mergeSessionChanges() after response is
        // built, which can miss values set by plugin controllers when the
        // response is a redirect. Without this, /advancedOidc/callback finds
        // no expectedState in the session and rejects the flow (invalidState).
        session()->save();

        return $authUrl.'?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $clientId,
            'redirect_uri' => $this->redirectUri(),
            'scope' => $this->scopes(),
            'state' => $state,
            'nonce' => $nonce,
        ]);
    }

    /**
     * Handle the IdP redirect: verify state, exchange the code, verify the ID
     * token, gate on roles, resolve/provision the user, and set the session.
     * Returns a redirect to the dashboard on success.
     *
     * Throws \RuntimeException on any failure; the controller turns that into a
     * notification and sends the user back to the login page (fail-closed).
     *
     * @throws \RuntimeException
     */
    public function handleCallback(string $code, string $state): Response
    {
        $expectedState = (string) session('advancedOidc.oauthState');
        $expectedNonce = (string) session('advancedOidc.oauthNonce');
        session(['advancedOidc.oauthState' => null]);
        session(['advancedOidc.oauthNonce' => null]);

        if ($code === '' || $state === '' || $expectedState === '' || ! hash_equals($expectedState, $state)) {
            throw new \RuntimeException(__('advancedOidc.error.invalidState'));
        }

        $tokens = $this->exchangeCode($code);
        $idToken = (string) ($tokens['id_token'] ?? '');
        if ($idToken === '') {
            throw new \RuntimeException(__('advancedOidc.error.noIdToken'));
        }

        $verifier = new TokenVerifier(
            issuer: $this->str('oidcProviderUrl'),
            clientId: $this->str('oidcClientId'),
            jwksUrl: $this->endpoints()['jwks'] ?? '',
            certificateString: $this->str('oidcCertificateString'),
            certificateFile: $this->str('oidcCertificateFile'),
        );

        $claims = $verifier->verify($idToken, $expectedNonce);

        // email_verified is mandatory (fail-closed): an unverified address must
        // not be trusted for matching an existing Leantime account by email.
        if (! filter_var($claims['email_verified'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
            throw new \RuntimeException(__('advancedOidc.error.emailNotVerified'));
        }

        $subject = trim((string) ($claims['sub'] ?? ''));
        if ($subject === '') {
            throw new \RuntimeException(__('advancedOidc.error.noSubject'));
        }

        $email = trim((string) $this->readClaimPath($claims, $this->fieldEmail()));
        if ($email === '') {
            throw new \RuntimeException(__('advancedOidc.error.noEmail'));
        }

        $roles = $this->extractRoles($claims, (string) ($tokens['access_token'] ?? ''), $verifier);
        $this->assertAllowedRole($roles);

        $user = $this->resolveOrProvisionUser($subject, $email, $claims);

        $this->authService->setUserSession($user, false);

        // Remember this session was established via OIDC and keep the verified
        // id_token for an RP-initiated logout (id_token_hint). Both are consumed
        // and cleared by the /advancedOidc/logout flow.
        session(['advancedOidc.viaOidc' => true]);
        session(['advancedOidc.idToken' => $idToken]);

        // Bridge the verified IdP roles to the PersonalAccessTokenAuth plugin so
        // it can gate PAT issuance on an IdP role. Runs AFTER setUserSession so
        // the session/userdata is the just-authenticated user. No-op if that
        // plugin is not installed.
        $this->applyPatEntitlement((int) ($user['id'] ?? 0), $roles);

        return Frontcontroller::redirect(BASE_URL.'/dashboard/home');
    }

    // --- Logout (RP-initiated single logout) ------------------------------

    /** Whether the current session was established through this OIDC flow. */
    public function isOidcSession(): bool
    {
        return (bool) session('advancedOidc.viaOidc');
    }

    /**
     * Whether a single logout (sign out of the IdP too) is possible — i.e. the
     * IdP exposes an end-session endpoint. When false, only a local Leantime
     * logout is offered.
     */
    public function canSingleLogout(): bool
    {
        return ($this->endpoints()['endSession'] ?? '') !== '';
    }

    /**
     * Log the user out. Always destroys the Leantime session and clears this
     * plugin's OIDC markers. When $alsoSignOutIdp is true and an end-session
     * endpoint is available, redirects the browser to the IdP's RP-initiated
     * logout (id_token_hint + post_logout_redirect_uri = <BASE_URL>/) so the IdP
     * session ends too; otherwise redirects to the Leantime home.
     */
    public function logout(bool $alsoSignOutIdp): Response
    {
        // Build the IdP logout URL BEFORE destroying the session — it needs the
        // stored id_token.
        $target = $alsoSignOutIdp ? $this->buildEndSessionUrl() : '';

        $this->authService->logout();
        $this->forgetOidcSession();

        return Frontcontroller::redirect($target !== '' ? $target : rtrim(BASE_URL, '/').'/');
    }

    /**
     * IdP RP-initiated logout URL, or '' if no end-session endpoint is known.
     * Sends id_token_hint (when stored) so a compliant IdP logs out without an
     * extra confirmation, plus client_id (helps when no hint) and the post-logout
     * redirect back to Leantime.
     */
    private function buildEndSessionUrl(): string
    {
        $endSession = $this->endpoints()['endSession'] ?? '';
        if ($endSession === '') {
            return '';
        }

        $params = ['post_logout_redirect_uri' => rtrim(BASE_URL, '/').'/'];

        $idToken = (string) session('advancedOidc.idToken');
        if ($idToken !== '') {
            $params['id_token_hint'] = $idToken;
        }

        $clientId = $this->str('oidcClientId');
        if ($clientId !== '') {
            $params['client_id'] = $clientId;
        }

        return $endSession.'?'.http_build_query($params);
    }

    /** Clear this plugin's own session keys (core logout does not know them). */
    private function forgetOidcSession(): void
    {
        session()->forget('advancedOidc.viaOidc');
        session()->forget('advancedOidc.idToken');
    }

    // --- Resolution / provisioning (§E, §F) -------------------------------

    /**
     * Resolve the Leantime user for a verified subject, or provision one.
     *   - subject already linked  -> that user (email is irrelevant now)
     *   - else email matches a user -> learn the link (§E), use that user
     *   - else create-user enabled  -> auto-provision + link (§F)
     *   - else                      -> reject (fail-closed)
     *
     * @param  array<string, mixed>  $claims
     * @return array<string, mixed>  the Leantime user row
     *
     * @throws \RuntimeException
     */
    private function resolveOrProvisionUser(string $subject, string $email, array $claims): array
    {
        $linkedUserId = $this->links->getUserIdBySubject($subject);
        if ($linkedUserId !== null) {
            $user = $this->userRepo->getUser($linkedUserId);
            if (is_array($user)) {
                // getUser() does not filter by status (unlike getUserByEmail,
                // which only returns active users), so a Leantime-side
                // deactivation must be enforced here or the subject link would
                // bypass it. Reject instead of falling through: the email
                // lookup below only matches active users, so falling through
                // would auto-provision a duplicate account when
                // oidcCreateUser is enabled.
                if (strtolower(trim((string) ($user['status'] ?? ''))) !== 'a') {
                    throw new \RuntimeException(__('advancedOidc.error.userInactive'));
                }

                return $user;
            }
            // Link points at a deleted user: fall through to re-resolve by email.
        }

        // §E — email fallback learning (used only at link time).
        $user = $this->userRepo->getUserByEmail($email);
        if (is_array($user)) {
            $this->links->addLink($subject, (int) $user['id'], $email);

            return $user;
        }

        // §F — auto-provision (gated by core oidcCreateUser).
        if (! $this->config->get('oidcCreateUser', false)) {
            throw new \RuntimeException(__('advancedOidc.error.userNotFound'));
        }

        $newUserId = $this->userRepo->addUser([
            'user' => $email,
            'firstname' => (string) $this->readClaimPath($claims, $this->field('oidcFieldFirstName', 'given_name')),
            'lastname' => (string) $this->readClaimPath($claims, $this->field('oidcFieldLastName', 'family_name')),
            'phone' => (string) $this->readClaimPath($claims, $this->field('oidcFieldPhone', 'phone_number')),
            'jobTitle' => (string) $this->readClaimPath($claims, $this->str('oidcFieldJobtitle')),
            'jobLevel' => (string) $this->readClaimPath($claims, $this->str('oidcFieldJoblevel')),
            'department' => (string) $this->readClaimPath($claims, $this->str('oidcFieldDepartment')),
            'role' => (int) $this->config->get('oidcDefaultRole', 20),
            'password' => '',
            'clientId' => '',
            'source' => 'oidc',
            'status' => 'a',
        ]);

        if ($newUserId === false) {
            throw new \RuntimeException(__('advancedOidc.error.provisionFailed'));
        }

        $user = $this->userRepo->getUserByEmail($email);
        if (! is_array($user)) {
            throw new \RuntimeException(__('advancedOidc.error.provisionFailed'));
        }

        $this->links->addLink($subject, (int) $user['id'], $email);

        return $user;
    }

    // --- Role gate --------------------------------------------------------

    /**
     * Reject the login unless the token carries at least one allowed IdP role.
     * Allowed roles come from OIDC_AUTH_ALLOWED_ROLES (comma-separated). An
     * empty/unset allowlist denies everyone (fail-closed) — the gate must be
     * configured explicitly.
     *
     * @param  array<int, string>  $tokenRoles  roles extracted from the token(s)
     *
     * @throws \RuntimeException
     */
    private function assertAllowedRole(array $tokenRoles): void
    {
        $allowed = $this->allowedRoles();
        if ($allowed === []) {
            throw new \RuntimeException(__('advancedOidc.error.rolesNotConfigured'));
        }

        if (array_intersect($allowed, $tokenRoles) === []) {
            throw new \RuntimeException(__('advancedOidc.error.roleDenied'));
        }
    }

    /**
     * Collect the IdP roles to gate on. Reads the configured roles claim
     * (OIDC_AUTH_ROLES_CLAIM, default realm_access.roles) from the ID token,
     * then — because Keycloak by default omits realm roles from the ID token —
     * falls back to the verified access token when the ID token carries none.
     *
     * @param  array<string, mixed>  $idClaims
     * @return array<int, string>
     */
    private function extractRoles(array $idClaims, string $accessToken, TokenVerifier $verifier): array
    {
        $roles = $this->readClaimPath($idClaims, $this->rolesClaim());

        if ((! is_array($roles) || $roles === []) && $accessToken !== '') {
            try {
                $accessClaims = $verifier->verifyAccessToken($accessToken);
                $roles = $this->readClaimPath($accessClaims, $this->rolesClaim());
            } catch (\Throwable $e) {
                report($e);
                $roles = [];
            }
        }

        return is_array($roles) ? array_map('strval', $roles) : [];
    }

    /** @return array<int, string> */
    private function allowedRoles(): array
    {
        $raw = (string) env('OIDC_AUTH_ALLOWED_ROLES', '');

        return array_values(array_filter(array_map('trim', explode(',', $raw)), static fn ($r) => $r !== ''));
    }

    private function rolesClaim(): string
    {
        $claim = trim((string) env('OIDC_AUTH_ROLES_CLAIM', ''));

        return $claim !== '' ? $claim : 'realm_access.roles';
    }

    // --- PAT issuance entitlement (PersonalAccessTokenAuth integration) ----

    /**
     * Forward the verified IdP roles to the PersonalAccessTokenAuth plugin so it
     * can gate Personal Access Token issuance on an IdP role (instead of a
     * Leantime role).
     *
     * Writes a boolean session signal the PAT plugin reads in its browser flow,
     * and — when the user is NOT entitled — asks the PAT plugin (if installed) to
     * revoke any tokens that user already holds. The PAT plugin itself decides
     * whether its OIDC-connect mode is active; this only forwards the signal.
     *
     * Entitlement = the user holds at least one role listed in
     * OIDC_PAT_ISSUE_ROLES (unset/empty => nobody is entitled, fail-closed).
     * This list is independent of the login gate OIDC_AUTH_ALLOWED_ROLES.
     *
     * @param  array<int, string>  $roles  roles already extracted+verified for login
     */
    private function applyPatEntitlement(int $userId, array $roles): void
    {
        $patRoles = $this->patIssueRoles();
        $allowed = $patRoles !== [] && array_intersect($patRoles, $roles) !== [];

        // Session signal consumed by PersonalAccessTokenAuth\Services\IssuancePolicy.
        // The key lives in this plugin's advancedOidc.* namespace by contract.
        session(['advancedOidc.patIssueAllowed' => $allowed]);

        if ($allowed || $userId <= 0) {
            return;
        }

        // Not entitled: let the PAT plugin revoke this user's tokens. Optional
        // integration — guarded so AdvancedOidc works without the PAT plugin.
        $policyClass = 'Leantime\\Plugins\\PersonalAccessTokenAuth\\Services\\IssuancePolicy';
        if (! class_exists($policyClass)) {
            return;
        }

        try {
            app()->make($policyClass)->enforceAtLogin($userId);
        } catch (\Throwable $e) {
            report($e);
        }
    }

    /**
     * IdP roles that entitle a user to issue Personal Access Tokens, from
     * OIDC_PAT_ISSUE_ROLES (comma-separated). Empty/unset => no one is entitled
     * (fail-closed).
     *
     * @return array<int, string>
     */
    private function patIssueRoles(): array
    {
        $raw = (string) env('OIDC_PAT_ISSUE_ROLES', '');

        return array_values(array_filter(array_map('trim', explode(',', $raw)), static fn ($r) => $r !== ''));
    }

    // --- Token exchange / discovery --------------------------------------

    /**
     * Exchange the authorization code for tokens and return the id_token.
     *
     * @throws \RuntimeException
     */
    private function exchangeCode(string $code): array
    {
        $tokenUrl = $this->endpoints()['token'] ?? '';
        if ($tokenUrl === '') {
            throw new \RuntimeException(__('advancedOidc.error.notConfigured'));
        }

        try {
            $response = Http::asForm()->post($tokenUrl, [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $this->redirectUri(),
                'client_id' => $this->str('oidcClientId'),
                'client_secret' => $this->str('oidcClientSecret'),
            ]);
        } catch (\Throwable $e) {
            report($e);
            throw new \RuntimeException(__('advancedOidc.error.networkError'));
        }

        if ($response->failed()) {
            Log::error('AdvancedOidc token request failed: '.$response->body());
            throw new \RuntimeException(__('advancedOidc.error.tokenExchangeFailed'));
        }

        $json = $response->json();

        return is_array($json) ? $json : [];
    }

    /**
     * Resolve the authorize/token/jwks endpoints. Explicit *_URL_OVERRIDE
     * config wins; otherwise discover via the provider's
     * /.well-known/openid-configuration. Cached per request.
     *
     * @return array{auth: string, token: string, jwks: string}
     */
    private function endpoints(): array
    {
        if (self::$endpoints !== null) {
            return self::$endpoints;
        }

        $auth = $this->str('oidcAuthUrl');
        $token = $this->str('oidcTokenUrl');
        $jwks = $this->str('oidcJwksUrl');
        $endSession = trim((string) env('OIDC_AUTH_END_SESSION_URL', ''));

        if ($auth === '' || $token === '' || $jwks === '' || $endSession === '') {
            $base = $this->str('oidcAutoDiscoverUrl');
            $base = $base !== '' ? $base : $this->str('oidcProviderUrl');
            $base = rtrim($base, '/');

            if ($base !== '') {
                try {
                    $wellKnown = Http::get($base.'/.well-known/openid-configuration')->json();
                    if (is_array($wellKnown)) {
                        $auth = $auth !== '' ? $auth : (string) ($wellKnown['authorization_endpoint'] ?? '');
                        $token = $token !== '' ? $token : (string) ($wellKnown['token_endpoint'] ?? '');
                        $jwks = $jwks !== '' ? $jwks : (string) ($wellKnown['jwks_uri'] ?? '');
                        $endSession = $endSession !== '' ? $endSession : (string) ($wellKnown['end_session_endpoint'] ?? '');
                    }
                } catch (\Throwable $e) {
                    report($e);
                }
            }
        }

        return self::$endpoints = ['auth' => $auth, 'token' => $token, 'jwks' => $jwks, 'endSession' => $endSession];
    }

    private function redirectUri(): string
    {
        $configured = trim((string) env('OIDC_AUTH_REDIRECT_URI', ''));
        if ($configured !== '') {
            return $configured;
        }

        return rtrim(BASE_URL, '/').'/advancedOidc/callback';
    }

    private function scopes(): string
    {
        $scopes = $this->str('oidcScopes');
        $scopes = $scopes !== '' ? $scopes : 'openid profile email';

        // openid is required to receive an id_token.
        if (! in_array('openid', preg_split('/\s+/', $scopes) ?: [], true)) {
            $scopes = 'openid '.$scopes;
        }

        return $scopes;
    }

    private function fieldEmail(): string
    {
        return $this->field('oidcFieldEmail', 'email');
    }

    // --- Claim helpers ----------------------------------------------------

    /**
     * Read a dot-separated claim path, e.g. "realm_access.roles" or "email".
     * Returns '' for a missing leaf scalar; returns the raw value (which may be
     * an array) when the path resolves to a non-leaf node.
     *
     * @param  array<string, mixed>  $claims
     */
    private function readClaimPath(array $claims, string $path): mixed
    {
        if ($path === '') {
            return '';
        }

        $node = $claims;
        foreach (explode('.', $path) as $segment) {
            if (! is_array($node) || ! array_key_exists($segment, $node)) {
                return '';
            }
            $node = $node[$segment];
        }

        return $node;
    }

    /** Core config string value (Environment), trimmed; '' when unset. */
    private function str(string $key): string
    {
        return trim((string) $this->config->get($key, ''));
    }

    /** Core config field-map value, falling back to a standard OIDC claim name. */
    private function field(string $key, string $default): string
    {
        $value = $this->str($key);

        return $value !== '' ? $value : $default;
    }
}

<?php

/**
 * SPDX-FileCopyrightText: 2026 AmariNoa
 * SPDX-License-Identifier: AGPL-3.0-only
 */

namespace Leantime\Plugins\AdvancedOidc\Services;

use Illuminate\Support\Facades\Http;
use OpenSSLAsymmetricKey;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Math\BigInteger;

/**
 * Verifies an OIDC ID token (JWT) end to end:
 *   - RS256 signature against the IdP's JWKS (or a configured certificate),
 *   - issuer matches the configured provider,
 *   - audience contains the configured client id,
 *   - not expired (exp), and
 *   - nonce matches the value this client sent on the authorize request.
 *
 * Returns the decoded claim set on success and throws on ANY failure — the
 * caller (Services\AdvancedOidc) treats a thrown exception as "reject login"
 * (fail-closed). Application-level claims (email_verified, email, sub, roles)
 * are intentionally NOT inspected here; that policy lives in the service.
 *
 * This is a clean-room reimplementation built on the same PHP/OpenSSL and
 * phpseclib primitives Leantime core uses, sharing no commercial code.
 */
class TokenVerifier
{
    /** Per-request JWKS cache keyed by jwks URL, so we fetch keys at most once. */
    private static array $jwksCache = [];

    public function __construct(
        private string $issuer,
        private string $clientId,
        private string $jwksUrl,
        private string $certificateString = '',
        private string $certificateFile = '',
    ) {}

    /**
     * Verify the token and return its claims. Throws on any validation failure.
     *
     * @return array<string, mixed> decoded JWT payload (claims)
     *
     * @throws \RuntimeException
     */
    public function verify(string $idToken, string $expectedNonce): array
    {
        $claims = $this->decodeVerified($idToken, 'ID token');

        // Audience must contain the client id (ID-token specific).
        if (! $this->audienceContainsClient($claims['aud'] ?? null)) {
            throw new \RuntimeException('ID token audience mismatch.');
        }

        // Nonce binds the token to this client's authorize request.
        if ($expectedNonce === '' || ! hash_equals($expectedNonce, (string) ($claims['nonce'] ?? ''))) {
            throw new \RuntimeException('ID token nonce mismatch.');
        }

        return $claims;
    }

    /**
     * Verify an access token and return its claims. Keycloak (and most IdPs) put
     * realm/client roles in the ACCESS token rather than the ID token, so the
     * role gate reads roles from here when the ID token omits them. We still
     * verify signature, issuer and expiry — but NOT audience (an access token's
     * `aud` targets resource servers like `account`, not this client) and NOT
     * nonce (access tokens carry none). The token is trusted to originate from
     * the IdP because it arrived on the authenticated back-channel token
     * response, and the signature ties it to the realm's keys.
     *
     * @return array<string, mixed>
     *
     * @throws \RuntimeException
     */
    public function verifyAccessToken(string $accessToken): array
    {
        return $this->decodeVerified($accessToken, 'access token');
    }

    /**
     * Decode a compact JWS, verify its RS256 signature, issuer and expiry, and
     * return the claim set. Shared by ID-token and access-token verification.
     *
     * @return array<string, mixed>
     *
     * @throws \RuntimeException
     */
    private function decodeVerified(string $jwt, string $label): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new \RuntimeException("Malformed {$label}.");
        }
        [$encodedHeader, $encodedPayload, $encodedSignature] = $parts;

        $header = json_decode($this->base64UrlDecode($encodedHeader), true);
        $claims = json_decode($this->base64UrlDecode($encodedPayload), true);

        if (! is_array($header) || ! is_array($claims)) {
            throw new \RuntimeException("Unreadable {$label}.");
        }

        $this->verifySignature($header, $encodedHeader, $encodedPayload, $encodedSignature);

        $iss = (string) ($claims['iss'] ?? '');
        if ($this->trimSlash($iss) !== $this->trimSlash($this->issuer)) {
            throw new \RuntimeException("{$label} issuer mismatch.");
        }

        $exp = (int) ($claims['exp'] ?? 0);
        if ($exp <= 0 || $exp < (time() - 60)) {
            throw new \RuntimeException("{$label} is expired.");
        }

        return $claims;
    }

    /** @param array<string, mixed> $header */
    private function verifySignature(array $header, string $encodedHeader, string $encodedPayload, string $encodedSignature): void
    {
        if (($header['alg'] ?? '') !== 'RS256') {
            throw new \RuntimeException('Unsupported token signing algorithm.');
        }

        $kid = (string) ($header['kid'] ?? '');
        $key = $this->resolvePublicKey($kid);
        if ($key === false) {
            throw new \RuntimeException('No matching signing key for the token.');
        }

        $signingInput = $encodedHeader.'.'.$encodedPayload;
        $signature = $this->base64UrlDecode($encodedSignature);

        if (openssl_verify($signingInput, $signature, $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new \RuntimeException('Token signature verification failed.');
        }
    }

    private function resolvePublicKey(string $kid): OpenSSLAsymmetricKey|false
    {
        // Explicit certificate overrides take precedence over JWKS discovery.
        if ($this->certificateString !== '') {
            return openssl_pkey_get_public($this->certificateString);
        }
        if ($this->certificateFile !== '') {
            $contents = @file_get_contents($this->certificateFile);

            return $contents !== false ? openssl_pkey_get_public($contents) : false;
        }

        foreach ($this->fetchJwks() as $key) {
            if (! is_array($key)) {
                continue;
            }
            // When the token carries a kid, only the matching JWK is acceptable.
            if ($kid !== '' && isset($key['kid']) && $key['kid'] !== $kid) {
                continue;
            }

            $pem = $this->jwkToPem($key);
            if ($pem !== '') {
                $resource = openssl_pkey_get_public($pem);
                if ($resource !== false) {
                    return $resource;
                }
            }
        }

        return false;
    }

    /** @return array<int, array<string, mixed>> */
    private function fetchJwks(): array
    {
        if ($this->jwksUrl === '') {
            return [];
        }
        if (isset(self::$jwksCache[$this->jwksUrl])) {
            return self::$jwksCache[$this->jwksUrl];
        }

        $response = Http::get($this->jwksUrl);
        if ($response->failed()) {
            throw new \RuntimeException('Could not fetch the IdP signing keys (JWKS).');
        }

        $body = $response->json();
        $keys = is_array($body) && isset($body['keys']) && is_array($body['keys']) ? $body['keys'] : [];

        return self::$jwksCache[$this->jwksUrl] = $keys;
    }

    /** Convert a single JWK (x5c cert or RSA n/e) to a PEM public key. */
    private function jwkToPem(array $key): string
    {
        if (isset($key['x5c'][0])) {
            return '-----BEGIN CERTIFICATE-----'.PHP_EOL
                .chunk_split($key['x5c'][0], 64, PHP_EOL)
                .'-----END CERTIFICATE-----';
        }

        if (isset($key['n'], $key['e'])) {
            $rsa = PublicKeyLoader::load([
                'n' => new BigInteger($this->base64UrlDecode($key['n']), 256),
                'e' => new BigInteger($this->base64UrlDecode($key['e']), 256),
            ]);

            return (string) $rsa;
        }

        return '';
    }

    private function audienceContainsClient(mixed $aud): bool
    {
        if ($this->clientId === '') {
            return false;
        }
        if (is_string($aud)) {
            return hash_equals($this->clientId, $aud);
        }
        if (is_array($aud)) {
            foreach ($aud as $entry) {
                if (is_string($entry) && hash_equals($this->clientId, $entry)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function trimSlash(string $value): string
    {
        return rtrim($value, '/');
    }

    private function base64UrlDecode(string $value): string
    {
        $remainder = strlen($value) % 4;
        if ($remainder) {
            $value .= str_repeat('=', 4 - $remainder);
        }

        return (string) base64_decode(strtr($value, '-_', '+/'));
    }
}

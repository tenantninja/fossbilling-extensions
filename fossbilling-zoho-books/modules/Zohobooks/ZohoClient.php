<?php

declare(strict_types=1);

namespace Box\Mod\Zohobooks;

/**
 * Thin Zoho Books REST API v3 client: OAuth token lifecycle + HTTP calls.
 * This is the only place in the module that talks to Zoho over the network.
 * Credentials in/out of this class are always encrypted at rest by the caller (Service).
 */
class ZohoClient
{
    private const ACCOUNTS_BASE = 'https://accounts.zoho.com';
    private const API_BASE = 'https://www.zohoapis.com/books/v3';

    public function __construct(
        private readonly string $clientId,
        private readonly string $clientSecret,
        private readonly ?string $orgId,
    ) {
    }

    public function getAuthorizeUrl(string $redirectUri, string $state): string
    {
        $scopes = implode(',', [
            'ZohoBooks.contacts.CREATE',
            'ZohoBooks.contacts.READ',
            'ZohoBooks.contacts.UPDATE',
            'ZohoBooks.invoices.CREATE',
            'ZohoBooks.invoices.READ',
            'ZohoBooks.invoices.UPDATE',
            'ZohoBooks.customerpayments.CREATE',
            'ZohoBooks.customerpayments.READ',
            'ZohoBooks.settings.READ',
        ]);

        $params = [
            'scope' => $scopes,
            'client_id' => $this->clientId,
            'response_type' => 'code',
            'access_type' => 'offline',
            'redirect_uri' => $redirectUri,
            'prompt' => 'consent',
            'state' => $state,
        ];

        return self::ACCOUNTS_BASE . '/oauth/v2/auth?' . http_build_query($params);
    }

    /**
     * Exchanges an authorization code for tokens. Returns ['access_token' => ..., 'refresh_token' => ..., 'expires_in' => ...].
     */
    public function exchangeCodeForToken(string $code, string $redirectUri): array
    {
        return $this->postForm(self::ACCOUNTS_BASE . '/oauth/v2/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'redirect_uri' => $redirectUri,
            'code' => $code,
        ]);
    }

    /**
     * Exchanges a stored refresh token for a fresh access token. Returns ['access_token' => ..., 'expires_in' => ...].
     */
    public function refreshAccessToken(string $refreshToken): array
    {
        return $this->postForm(self::ACCOUNTS_BASE . '/oauth/v2/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'refresh_token' => $refreshToken,
        ]);
    }

    public function searchContactByEmail(string $accessToken, string $email): ?array
    {
        $result = $this->request('GET', '/contacts', $accessToken, [
            'email' => $email,
            'organization_id' => $this->orgId,
        ]);

        $contacts = $result['contacts'] ?? [];

        return $contacts[0] ?? null;
    }

    public function createContact(string $accessToken, array $payload): array
    {
        return $this->request('POST', '/contacts', $accessToken, ['organization_id' => $this->orgId], $payload);
    }

    public function updateContact(string $accessToken, string $contactId, array $payload): array
    {
        return $this->request('PUT', "/contacts/{$contactId}", $accessToken, ['organization_id' => $this->orgId], $payload);
    }

    public function createInvoice(string $accessToken, array $payload): array
    {
        return $this->request('POST', '/invoices', $accessToken, ['organization_id' => $this->orgId], $payload);
    }

    public function recordPayment(string $accessToken, array $payload): array
    {
        return $this->request('POST', '/customerpayments', $accessToken, ['organization_id' => $this->orgId], $payload);
    }

    public function getChartOfAccounts(string $accessToken): array
    {
        $result = $this->request('GET', '/chartofaccounts', $accessToken, ['organization_id' => $this->orgId]);

        return $result['chartofaccounts'] ?? [];
    }

    private function request(string $method, string $path, string $accessToken, array $query = [], ?array $jsonBody = null): array
    {
        $url = self::API_BASE . $path;
        $query = array_filter($query, static fn ($v) => $v !== null && $v !== '');
        if ($query !== []) {
            $url .= '?' . http_build_query($query);
        }

        $headers = [
            'Authorization: Zoho-oauthtoken ' . $accessToken,
        ];

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT => 30,
        ]);

        if ($jsonBody !== null) {
            $headers[] = 'Content-Type: application/json';
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($jsonBody, JSON_THROW_ON_ERROR));
        }

        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlError = curl_error($ch);

        if ($body === false) {
            throw new \RuntimeException("Zoho API request failed (network error): {$curlError}");
        }

        $decoded = json_decode($body, true) ?? [];

        if ($status >= 400) {
            $message = $decoded['message'] ?? 'unknown error';
            throw new \RuntimeException("Zoho API error ({$status}): {$message}");
        }

        return $decoded;
    }

    private function postForm(string $url, array $fields): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query($fields),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT => 30,
        ]);

        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlError = curl_error($ch);

        if ($body === false) {
            throw new \RuntimeException("Zoho OAuth request failed (network error): {$curlError}");
        }

        $decoded = json_decode($body, true) ?? [];

        if ($status >= 400 || isset($decoded['error'])) {
            $message = $decoded['error'] ?? 'unknown error';
            throw new \RuntimeException("Zoho OAuth error ({$status}): {$message}");
        }

        return $decoded;
    }
}

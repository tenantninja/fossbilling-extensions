<?php

declare(strict_types=1);

namespace Box\Mod\Zohobooks\Controller;

class Admin implements \FOSSBilling\InjectionAwareInterface
{
    protected ?\Pimple\Container $di = null;

    public function setDi(\Pimple\Container $di): void
    {
        $this->di = $di;
    }

    public function getDi(): ?\Pimple\Container
    {
        return $this->di;
    }

    public function register(\Box_App &$app): void
    {
        $app->get('/zohobooks', 'get_index', [], static::class);
        $app->get('/zohobooks/oauth_callback', 'get_oauth_callback', [], static::class);
    }

    public function get_index(\Box_App $app): string
    {
        $this->di['is_admin_logged'];

        return $app->render('mod_zohobooks_settings');
    }

    /**
     * Zoho redirects here after the admin grants consent, with ?code=...&state=...
     * This is a top-level cross-site redirect from accounts.zoho.com, so the admin session
     * cookie (SameSite=Strict) is never sent to us here — we deliberately do NOT gate this
     * route on is_admin_logged. Instead, the `state` param (single-use, 10-minute expiry,
     * generated only via an authenticated same-site call in Service::getAuthorizeUrl()) proves
     * this request followed a connect flow that a logged-in admin actually initiated.
     */
    public function get_oauth_callback(\Box_App $app): string
    {
        $code = $_GET['code'] ?? null;
        $state = $_GET['state'] ?? null;
        if (!$code || !$state) {
            throw new \FOSSBilling\Exception('Missing authorization code or state from Zoho.');
        }

        // Behind a reverse proxy terminating TLS (this instance sits behind a Cloudflare
        // Tunnel), $_SERVER['HTTPS'] often isn't set even though the browser used https —
        // check the common forwarded-proto headers first (matches what the browser-side JS
        // sent via window.location.origin when starting the flow). If a proxied hostname
        // reaches us with none of these set, assume https rather than silently building a
        // mismatched http:// redirect_uri — a bare IP:port host (direct/dev access) is the
        // one case that's genuinely plain http.
        $forwardedProto = $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? null;
        $cfVisitor = $_SERVER['HTTP_CF_VISITOR'] ?? null;
        $host = $_SERVER['HTTP_HOST'] ?? '';

        if ($forwardedProto) {
            $scheme = strtolower(trim(explode(',', $forwardedProto)[0]));
        } elseif ($cfVisitor && str_contains($cfVisitor, '"scheme":"https"')) {
            $scheme = 'https';
        } elseif (($_SERVER['HTTPS'] ?? 'off') !== 'off') {
            $scheme = 'https';
        } elseif (!preg_match('/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/', $host)) {
            $scheme = 'https';
        } else {
            $scheme = 'http';
        }
        $redirectUri = $scheme . '://' . $host . '/index.php/admin/zohobooks/oauth_callback';
        $this->di['mod_service']('zohobooks')->handleOAuthCallback($code, $redirectUri, $state);

        return $app->render('mod_zohobooks_settings', ['connected' => true]);
    }
}

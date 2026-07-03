<?php

declare(strict_types=1);

namespace Box\Mod\Zohobooks;

class Service implements \FOSSBilling\InjectionAwareInterface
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

    public function getModulePermissions(): array
    {
        return [
            'view' => [
                'type' => 'bool',
                'display_name' => __trans('View Zoho Books sync status and log'),
            ],
            'manage' => [
                'type' => 'bool',
                'display_name' => __trans('Configure Zoho Books sync and trigger manual runs'),
            ],
            'manage_settings' => [],
        ];
    }

    public function install(): bool
    {
        $db = $this->di['db'];

        $db->exec('
            CREATE TABLE IF NOT EXISTS `zoho_sync_link` (
                `id` INT AUTO_INCREMENT PRIMARY KEY,
                `entity_type` ENUM(\'contact\', \'invoice\', \'payment\') NOT NULL,
                `fossbilling_id` INT NOT NULL,
                `zoho_id` VARCHAR(64) NOT NULL,
                `zoho_number` VARCHAR(64) NULL,
                `synced_at` DATETIME NOT NULL,
                UNIQUE KEY `uq_entity` (`entity_type`, `fossbilling_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        ');

        $db->exec('
            CREATE TABLE IF NOT EXISTS `zoho_sync_log` (
                `id` INT AUTO_INCREMENT PRIMARY KEY,
                `run_type` ENUM(\'cron\', \'manual\') NOT NULL,
                `started_at` DATETIME NOT NULL,
                `finished_at` DATETIME NULL,
                `status` ENUM(\'running\', \'success\', \'partial_failure\', \'failed\') NOT NULL,
                `contacts_created` INT NOT NULL DEFAULT 0,
                `contacts_updated` INT NOT NULL DEFAULT 0,
                `invoices_created` INT NOT NULL DEFAULT 0,
                `payments_marked` INT NOT NULL DEFAULT 0,
                `errors` TEXT NULL,
                `triggered_by` INT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        ');

        $db->exec('
            CREATE TABLE IF NOT EXISTS `zoho_sync_config` (
                `key` VARCHAR(64) PRIMARY KEY,
                `value` TEXT NOT NULL,
                `is_secret` TINYINT(1) NOT NULL DEFAULT 0
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        ');

        return true;
    }

    public function uninstall(): bool
    {
        // Deliberately does not drop tables — financial sync history/links must survive
        // an accidental module disable/reinstall. Manual DB cleanup only, if ever needed.
        return true;
    }

    // ---- Config (encrypted-at-rest for secrets) ----------------------------------------

    public function getConfig(string $key, mixed $default = null): mixed
    {
        $row = $this->di['db']->getRow('SELECT `value`, `is_secret` FROM zoho_sync_config WHERE `key` = :key', [':key' => $key]);
        if (empty($row)) {
            return $default;
        }

        return $row['is_secret'] ? $this->decrypt($row['value']) : $row['value'];
    }

    public function setConfig(string $key, string $value, bool $isSecret = false): void
    {
        $stored = $isSecret ? $this->encrypt($value) : $value;

        $this->di['db']->exec(
            'INSERT INTO zoho_sync_config (`key`, `value`, `is_secret`) VALUES (:key, :value, :is_secret)
             ON DUPLICATE KEY UPDATE `value` = :value, `is_secret` = :is_secret',
            [':key' => $key, ':value' => $stored, ':is_secret' => $isSecret ? 1 : 0]
        );
    }

    /**
     * Returns config safe to show in the admin UI: secrets are represented as booleans
     * (configured or not), never their actual value.
     */
    public function getConfigForDisplay(): array
    {
        return [
            'connected' => (bool) $this->getConfig('zoho_refresh_token'),
            'org_id' => $this->getConfig('zoho_org_id', ''),
            'account_id_hosting' => $this->getConfig('account_id_hosting', '5997999000000108041'),
            'account_id_domains' => $this->getConfig('account_id_domains', '5997999000000096192'),
            'cron_interval_minutes' => (int) $this->getConfig('cron_interval_minutes', '5'),
            'sync_contacts_enabled' => $this->getConfig('sync_contacts_enabled', '1') === '1',
            'sync_invoices_enabled' => $this->getConfig('sync_invoices_enabled', '1') === '1',
            'sync_payments_enabled' => $this->getConfig('sync_payments_enabled', '1') === '1',
            'excluded_client_ids' => $this->getConfig('excluded_client_ids', '1,13'),
        ];
    }

    private function getExcludedClientIds(): array
    {
        $raw = $this->getConfig('excluded_client_ids', '1,13');

        return array_filter(array_map('intval', explode(',', $raw)));
    }

    private function encrypt(string $plaintext): string
    {
        $key = $this->getEncryptionKey();
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);

        return base64_encode($iv . $tag . $ciphertext);
    }

    private function decrypt(string $stored): string
    {
        $key = $this->getEncryptionKey();
        $raw = base64_decode($stored, true);
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ciphertext = substr($raw, 28);

        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($plaintext === false) {
            throw new \RuntimeException('Failed to decrypt Zoho sync config value — encryption key mismatch or corrupted data.');
        }

        return $plaintext;
    }

    private function getEncryptionKey(): string
    {
        $b64 = getenv('ZOHO_ENCRYPTION_KEY');
        if (!$b64) {
            throw new \RuntimeException('ZOHO_ENCRYPTION_KEY environment variable is not set.');
        }

        $key = base64_decode($b64, true);
        if ($key === false || strlen($key) !== 32) {
            throw new \RuntimeException('ZOHO_ENCRYPTION_KEY must be a base64-encoded 32-byte key (openssl rand -base64 32).');
        }

        return $key;
    }

    // ---- OAuth ---------------------------------------------------------------------------

    private function makeClient(): ZohoClient
    {
        $clientId = getenv('ZOHO_CLIENT_ID') ?: '';
        $clientSecret = getenv('ZOHO_CLIENT_SECRET') ?: '';
        $orgId = $this->getConfig('zoho_org_id');

        if (!$clientId || !$clientSecret) {
            throw new \RuntimeException('ZOHO_CLIENT_ID / ZOHO_CLIENT_SECRET environment variables are not set.');
        }

        return new ZohoClient($clientId, $clientSecret, $orgId);
    }

    /**
     * The callback request is a top-level cross-site redirect from accounts.zoho.com, so the
     * admin session cookie (SameSite=Strict) is never sent back to us there. We can't rely on
     * is_admin_logged at the callback, so we use the OAuth `state` parameter instead: generated
     * here (an authenticated, same-site AJAX call, so the session works fine), then checked at
     * the callback with no session dependency. Only someone who already has an authenticated
     * admin session could have obtained a valid state value in the first place.
     */
    public function getAuthorizeUrl(string $redirectUri): string
    {
        $state = bin2hex(random_bytes(32));
        $this->setConfig('oauth_state', $state, false);
        $this->setConfig('oauth_state_expires_at', (string) (time() + 600), false);

        return $this->makeClient()->getAuthorizeUrl($redirectUri, $state);
    }

    public function handleOAuthCallback(string $code, string $redirectUri, string $state): void
    {
        $expected = $this->getConfig('oauth_state');
        $expiresAt = (int) $this->getConfig('oauth_state_expires_at', '0');

        if (!$expected || !hash_equals($expected, $state) || time() > $expiresAt) {
            throw new \RuntimeException('Zoho OAuth state mismatch or expired — please click "Connect to Zoho" again.');
        }

        $this->setConfig('oauth_state', '', false);

        $tokens = $this->makeClient()->exchangeCodeForToken($code, $redirectUri);

        if (empty($tokens['refresh_token'])) {
            throw new \RuntimeException('Zoho did not return a refresh token. Try reconnecting with prompt=consent (already default) or revoke prior access in Zoho and retry.');
        }

        $this->setConfig('zoho_refresh_token', $tokens['refresh_token'], true);
        $this->setConfig('zoho_access_token', $tokens['access_token'], true);
        $this->setConfig('zoho_access_token_expires_at', (string) (time() + (int) $tokens['expires_in']), false);
    }

    private function getValidAccessToken(): string
    {
        $expiresAt = (int) $this->getConfig('zoho_access_token_expires_at', '0');
        if ($expiresAt > time() + 60) {
            return $this->getConfig('zoho_access_token', '');
        }

        $refreshToken = $this->getConfig('zoho_refresh_token');
        if (!$refreshToken) {
            throw new \RuntimeException('Zoho Books is not connected. Authorize it from the admin settings page first.');
        }

        $tokens = $this->makeClient()->refreshAccessToken($refreshToken);
        $this->setConfig('zoho_access_token', $tokens['access_token'], true);
        $this->setConfig('zoho_access_token_expires_at', (string) (time() + (int) $tokens['expires_in']), false);

        return $tokens['access_token'];
    }

    // ---- Cron hook -------------------------------------------------------------------------

    public static function onAfterAdminCronRun(\Box_Event $event): void
    {
        $di = $event->getDi();
        $service = $di['mod_service']('zohobooks');

        if (!$service->getConfig('zoho_refresh_token')) {
            return; // not connected yet — nothing to do
        }

        $intervalMinutes = (int) $service->getConfig('cron_interval_minutes', '5');
        $lastRun = (int) $service->getConfig('last_cron_run_at', '0');
        if (time() - $lastRun < $intervalMinutes * 60) {
            return; // not due yet
        }

        $service->setConfig('last_cron_run_at', (string) time(), false);
        $service->runSync('cron', null);
    }

    // ---- Sync orchestration ----------------------------------------------------------------

    public function runSync(string $runType, ?int $triggeredBy): array
    {
        $db = $this->di['db'];
        $logBean = $db->dispense('zoho_sync_log');
        $logBean->run_type = $runType;
        $logBean->started_at = date('Y-m-d H:i:s');
        $logBean->status = 'running';
        $logBean->triggered_by = $triggeredBy;
        $logId = $db->store($logBean);

        $counts = ['contacts_created' => 0, 'contacts_updated' => 0, 'invoices_created' => 0, 'payments_marked' => 0];
        $errors = [];

        try {
            $accessToken = $this->getValidAccessToken();
            $config = $this->getConfigForDisplay();

            if ($config['sync_contacts_enabled']) {
                $this->syncContacts($accessToken, $counts, $errors);
            }
            if ($config['sync_invoices_enabled']) {
                $this->syncInvoices($accessToken, $counts, $errors);
            }
            if ($config['sync_payments_enabled']) {
                $this->syncPayments($accessToken, $counts, $errors);
            }

            $status = $errors === [] ? 'success' : 'partial_failure';
        } catch (\Throwable $e) {
            $errors[] = ['entity_type' => 'run', 'fossbilling_id' => null, 'message' => $e->getMessage()];
            $status = 'failed';
        }

        $db->exec(
            'UPDATE zoho_sync_log SET finished_at = :finished_at, status = :status,
                contacts_created = :cc, contacts_updated = :cu, invoices_created = :ic, payments_marked = :pm,
                errors = :errors WHERE id = :id',
            [
                ':finished_at' => date('Y-m-d H:i:s'),
                ':status' => $status,
                ':cc' => $counts['contacts_created'],
                ':cu' => $counts['contacts_updated'],
                ':ic' => $counts['invoices_created'],
                ':pm' => $counts['payments_marked'],
                ':errors' => $errors === [] ? null : json_encode($errors),
                ':id' => $logId,
            ]
        );

        return ['status' => $status, 'counts' => $counts, 'errors' => $errors];
    }

    private function syncContacts(string $accessToken, array &$counts, array &$errors): void
    {
        $client = $this->makeClient();
        $db = $this->di['db'];

        $clients = $db->find('Client', 'status != :archived', [':archived' => 'archived']);
        $excluded = $this->getExcludedClientIds();

        foreach ($clients as $model) {
            if (in_array((int) $model->id, $excluded, true)) {
                continue;
            }

            try {
                $existing = $db->getRow(
                    'SELECT zoho_id FROM zoho_sync_link WHERE entity_type = "contact" AND fossbilling_id = :id',
                    [':id' => $model->id]
                );

                $updatePayload = [
                    'email' => $model->email,
                    'phone' => trim(($model->phone_cc ?? '') . ($model->phone ?? '')),
                    'billing_address' => [
                        'address' => $model->address_1,
                        'street2' => $model->address_2,
                        'city' => $model->city,
                        'country' => $model->country,
                    ],
                ];

                // contact_name is only set on first create. For an already-linked contact,
                // Zoho's real display name (e.g. "Repear (AED)") is authoritative — pushing
                // FOSSBilling's synthetic client name would overwrite it, and collided with
                // Zoho's trashed-name reservation from the duplicate-cleanup on 2026-07-02.
                $createPayload = $updatePayload + [
                    'contact_name' => trim($model->first_name . ' ' . $model->last_name),
                    'cf_fossbilling_client_id' => (string) $model->id,
                ];

                if ($existing) {
                    $client->updateContact($accessToken, $existing['zoho_id'], $updatePayload);
                    $db->exec(
                        'UPDATE zoho_sync_link SET synced_at = :now WHERE entity_type = "contact" AND fossbilling_id = :id',
                        [':now' => date('Y-m-d H:i:s'), ':id' => $model->id]
                    );
                    $this->setClientAlternativeId($db, $model, $existing['zoho_id']);
                    $counts['contacts_updated']++;
                    continue;
                }

                $found = $client->searchContactByEmail($accessToken, $model->email);
                $zohoId = $found['contact_id'] ?? null;

                if (!$zohoId) {
                    $created = $client->createContact($accessToken, $createPayload);
                    $zohoId = $created['contact']['contact_id'];
                } else {
                    // Matched an existing Zoho contact by email (not yet linked) — same rule:
                    // don't overwrite its real display name with FOSSBilling's synthetic one.
                    $client->updateContact($accessToken, $zohoId, $updatePayload);
                }

                $this->setClientAlternativeId($db, $model, $zohoId);

                $linkBean = $db->dispense('zoho_sync_link');
                $linkBean->entity_type = 'contact';
                $linkBean->fossbilling_id = $model->id;
                $linkBean->zoho_id = $zohoId;
                $linkBean->synced_at = date('Y-m-d H:i:s');
                $db->store($linkBean);
                $counts['contacts_created']++;
            } catch (\Throwable $e) {
                $errors[] = ['entity_type' => 'contact', 'fossbilling_id' => $model->id, 'message' => $e->getMessage()];
            }
        }
    }

    /**
     * Mirrors the Zoho contact ID into FOSSBilling's own "Alternative ID" field
     * (client.aid — "Used to identify client on foreign system"), so the link is visible
     * directly on the client profile in FOSSBilling admin, not just in zoho_sync_link.
     */
    private function setClientAlternativeId($db, $model, string $zohoContactId): void
    {
        if ($model->aid !== $zohoContactId) {
            $model->aid = $zohoContactId;
            $db->store($model);
        }
    }

    private function syncInvoices(string $accessToken, array &$counts, array &$errors): void
    {
        $client = $this->makeClient();
        $db = $this->di['db'];
        $config = $this->getConfigForDisplay();
        $excluded = $this->getExcludedClientIds();

        $invoices = $db->find('Invoice', 'client_id NOT IN (' . implode(',', array_merge($excluded, [0])) . ')');

        foreach ($invoices as $invoice) {
            try {
                $alreadySynced = $db->getRow(
                    'SELECT id FROM zoho_sync_link WHERE entity_type = "invoice" AND fossbilling_id = :id',
                    [':id' => $invoice->id]
                );
                if ($alreadySynced) {
                    continue;
                }

                $contactLink = $db->getRow(
                    'SELECT zoho_id FROM zoho_sync_link WHERE entity_type = "contact" AND fossbilling_id = :id',
                    [':id' => $invoice->client_id]
                );
                if (!$contactLink) {
                    // Client has no confirmed Zoho contact link yet — skip rather than guess.
                    continue;
                }

                $items = $db->find('InvoiceItem', 'invoice_id = :id', [':id' => $invoice->id]);
                $lineItems = [];
                foreach ($items as $item) {
                    $lineItems[] = [
                        'name' => $item->title,
                        'description' => $item->title,
                        'rate' => (float) $item->price,
                        'quantity' => (int) $item->quantity,
                        'account_id' => $this->resolveLineItemAccount($db, $item, $config),
                    ];
                }

                if ($lineItems === []) {
                    continue;
                }

                $tnInvoiceNumber = trim(($invoice->serie ?? '') . $invoice->nr);
                $payload = [
                    'customer_id' => $contactLink['zoho_id'],
                    'date' => date('Y-m-d', strtotime($invoice->created_at)),
                    'due_date' => $invoice->due_at ? date('Y-m-d', strtotime($invoice->due_at)) : date('Y-m-d', strtotime($invoice->created_at)),
                    'line_items' => $lineItems,
                    'custom_fields' => [
                        ['api_name' => 'cf_tn_invoice_number', 'value' => $tnInvoiceNumber],
                    ],
                ];

                $created = $client->createInvoice($accessToken, $payload);
                $zohoInvoiceId = $created['invoice']['invoice_id'];
                $zohoInvoiceNumber = $created['invoice']['invoice_number'] ?? null;

                $linkBean = $db->dispense('zoho_sync_link');
                $linkBean->entity_type = 'invoice';
                $linkBean->fossbilling_id = $invoice->id;
                $linkBean->zoho_id = $zohoInvoiceId;
                $linkBean->zoho_number = $zohoInvoiceNumber;
                $linkBean->synced_at = date('Y-m-d H:i:s');
                $db->store($linkBean);
                $counts['invoices_created']++;
            } catch (\Throwable $e) {
                $errors[] = ['entity_type' => 'invoice', 'fossbilling_id' => $invoice->id, 'message' => $e->getMessage()];
            }
        }
    }

    /**
     * Routes a line item to the Hosting or Domains chart-of-account based on the linked
     * order's product type. Falls back to no account_id (Zoho's own default) if the item
     * isn't tied to a recognized product type — e.g. a manually added custom line item.
     */
    private function resolveLineItemAccount($db, $item, array $config): ?string
    {
        if ($item->type !== 'order' || empty($item->rel_id)) {
            return null;
        }

        $productType = $db->getCell(
            'SELECT p.type FROM client_order co LEFT JOIN product p ON co.product_id = p.id WHERE co.id = :id',
            [':id' => $item->rel_id]
        );

        return match ($productType) {
            'domain' => $config['account_id_domains'],
            'hosting' => $config['account_id_hosting'],
            default => null,
        };
    }

    private function syncPayments(string $accessToken, array &$counts, array &$errors): void
    {
        $client = $this->makeClient();
        $db = $this->di['db'];

        // Only invoices already synced to Zoho, actually paid (not refunded/unpaid/etc),
        // and not yet recorded as a payment.
        $rows = $db->getAll("
            SELECT i.id AS invoice_id, i.base_income, i.paid_at, i.currency,
                   il.zoho_id AS zoho_invoice_id,
                   cl.zoho_id AS zoho_contact_id
            FROM invoice i
            JOIN zoho_sync_link il ON il.entity_type = 'invoice' AND il.fossbilling_id = i.id
            JOIN zoho_sync_link cl ON cl.entity_type = 'contact' AND cl.fossbilling_id = i.client_id
            WHERE i.status = 'paid'
              AND NOT EXISTS (
                  SELECT 1 FROM zoho_sync_link pl WHERE pl.entity_type = 'payment' AND pl.fossbilling_id = i.id
              )
        ");

        foreach ($rows as $row) {
            try {
                $payload = [
                    'customer_id' => $row['zoho_contact_id'],
                    'payment_mode' => 'other',
                    'amount' => (float) $row['base_income'],
                    'date' => $row['paid_at'] ? date('Y-m-d', strtotime($row['paid_at'])) : date('Y-m-d'),
                    'invoices' => [
                        ['invoice_id' => $row['zoho_invoice_id'], 'amount_applied' => (float) $row['base_income']],
                    ],
                ];

                $created = $client->recordPayment($accessToken, $payload);
                $zohoPaymentId = $created['payment']['payment_id'];

                $linkBean = $db->dispense('zoho_sync_link');
                $linkBean->entity_type = 'payment';
                $linkBean->fossbilling_id = $row['invoice_id'];
                $linkBean->zoho_id = $zohoPaymentId;
                $linkBean->synced_at = date('Y-m-d H:i:s');
                $db->store($linkBean);
                $counts['payments_marked']++;
            } catch (\Throwable $e) {
                $errors[] = ['entity_type' => 'payment', 'fossbilling_id' => $row['invoice_id'], 'message' => $e->getMessage()];
            }
        }
    }
}

<?php

declare(strict_types=1);

namespace Box\Mod\Zohobooks\Api;

class Admin extends \FOSSBilling\Api\AbstractApi
{
    public function get_config($data): array
    {
        return $this->getService()->getConfigForDisplay();
    }

    public function set_config($data): bool
    {
        $service = $this->getService();

        foreach (['zoho_org_id', 'account_id_hosting', 'account_id_domains', 'cron_interval_minutes', 'excluded_client_ids'] as $key) {
            if (isset($data[$key])) {
                $service->setConfig($key, (string) $data[$key], false);
            }
        }

        foreach (['sync_contacts_enabled', 'sync_invoices_enabled', 'sync_payments_enabled'] as $key) {
            if (isset($data[$key])) {
                $service->setConfig($key, $data[$key] ? '1' : '0', false);
            }
        }

        return true;
    }

    public function oauth_authorize_url($data): array
    {
        $redirectUri = $data['redirect_uri'] ?? '';
        if (!$redirectUri) {
            throw new \FOSSBilling\Exception('redirect_uri is required');
        }

        return ['url' => $this->getService()->getAuthorizeUrl($redirectUri)];
    }

    public function run_sync($data): array
    {
        $adminId = $this->identity->id ?? null;

        return $this->getService()->runSync('manual', $adminId);
    }

    public function get_log($data): array
    {
        $limit = (int) ($data['limit'] ?? 20);
        $rows = $this->di['db']->getAll('SELECT * FROM zoho_sync_log ORDER BY started_at DESC LIMIT ' . $limit);

        foreach ($rows as &$row) {
            $row['errors'] = $row['errors'] ? json_decode($row['errors'], true) : [];
        }

        return $rows;
    }
}

<?php

/*
 * Copyright (C) 2023 Deciso B.V.
 * Copyright (C) 2018 Michael Muenz <m.muenz@gmail.com>
 * Copyright (C) 2026 AmneziaWG Contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Amneziawg\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Amneziawg\Client;
use OPNsense\Amneziawg\Server;

/**
 * Class ServiceController
 * @package OPNsense\Amneziawg
 */
class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\Amneziawg\General';
    protected static $internalServiceTemplate = 'OPNsense/Amneziawg';
    protected static $internalServiceEnabled = 'enabled';
    protected static $internalServiceName = 'amneziawg';

    /**
     * @return array
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }

        $backend = new Backend();
        $this->runInterfaceRegistration();
        $backend->configdRun('template reload ' . escapeshellarg(static::$internalServiceTemplate));
        $backend->configdpRun('amneziawg configure');

        return ['result' => 'ok'];
    }

    /**
     * Pre-flight check for /usr/local/bin/amneziawg-go binary presence, arch, and AWG 3.1 capability
     * @return array
     */
    public function healthAction()
    {
        $raw = (new Backend())->configdRun('amneziawg health');
        $payload = json_decode((string)$raw, true);
        if (!is_array($payload) || empty($payload['status'])) {
            return [
                'status' => 'error',
                'binary' => '/usr/local/bin/amneziawg-go',
                'version' => '',
                'awg31_capable' => false,
                'message' => gettext('Unable to verify amneziawg-go binary health via configd.'),
            ];
        }
        return $payload;
    }

    /**
     * awg show all dump output
     * @return array
     */
    public function showAction()
    {
        $payload = json_decode((new Backend())->configdRun('amneziawg show'), true);
        $records = !empty($payload) && !empty($payload['records']) ? $payload['records'] : [];
        $key_descriptions = [];
        $ifnames = [];
        $online_thresholds = [];
        $peers = [];
        foreach ((new Client())->clients->client->iterateItems() as $key => $client) {
            $peers[$key] = ['name' => (string)$client->name, 'pubkey' => (string)$client->pubkey];
        }
        $parseRangeHi = function (string $val, int $default): int {
            $val = trim($val);
            if ($val === '') {
                return $default;
            }
            $parts = explode('-', $val, 2);
            $hi = count($parts) === 2 ? $parts[1] : $parts[0];
            return ctype_digit($hi) ? (int)$hi : $default;
        };
        foreach ((new Server())->servers->server->iterateItems() as $key => $server) {
            $if = (string)$server->interface;
            $key_descriptions[$if . '-' . $server->pubkey] = (string)$server->name;
            foreach (explode(',', (string)$server->peers) as $peer) {
                if (!empty($peers[$peer])) {
                    $key_descriptions[$if . '-' . $peers[$peer]['pubkey']] = $peers[$peer]['name'];
                }
            }
            $ifnames[$if] = (string)$server->name;
            $rejectHi = $parseRangeHi((string)$server->reject_after_time, 180);
            $rekeyHi = $parseRangeHi((string)$server->rekey_after_time, 120);
            $online_thresholds[$if] = max(300, $rejectHi + 120, ($rekeyHi * 2) + 60);
        }
        foreach ($records as &$record) {
            $record['name'] = '';
            if (!empty($record['public-key'])) {
                $key = $record['if'] . '-' . $record['public-key'];
                if (!empty($key_descriptions[$key])) {
                    $record['name'] = $key_descriptions[$key];
                }
            }

            if (!empty($record['latest-handshake'])) {
                $record['latest-handshake-age'] = time() - (int)$record['latest-handshake'];
                $record['latest-handshake-epoch'] = date('Y-m-d H:i:s', (int)$record['latest-handshake']);
            } else {
                $record['latest-handshake-age'] = null;
                $record['latest-handshake-epoch'] = null;
            }

            $threshold = $online_thresholds[$record['if']] ?? 300;
            if ($record['type'] === 'peer') {
                if (!is_null($record['latest-handshake-age'])) {
                    $record['peer-status'] = $record['latest-handshake-age'] <= $threshold ? 'online' : 'stale';
                } else {
                    $record['peer-status'] = 'offline';
                }
            } else {
                $record['peer-status'] = null;
            }

            $record['ifname'] = $ifnames[$record['if']] ?? $record['if'];
        }
        $filter_funct = null;
        $types = $this->request->get('type');
        if (!empty($types)) {
            $filter_funct = function ($record) use ($types) {
                return in_array($record['type'], $types);
            };
        }
        return $this->searchRecordsetBase($records, null, null, $filter_funct);
    }
}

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

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;
use OPNsense\Amneziawg\Server;
use OPNsense\Core\Backend;
use OPNsense\Firewall\Util;

class ClientController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'client';
    protected static $internalModelClass = '\OPNsense\Amneziawg\Client';

    public function pskAction()
    {
        if ($this->request->isGet()) {
            return json_decode((new Backend())->configdRun('amneziawg gen_psk'), true);
        }
        return ['status' => 'failed'];
    }

    public function listServersAction()
    {
        if ($this->request->isGet()) {
            $results = ['rows' => [], 'status' => 'ok'];
            foreach ((new Server())->servers->server->iterateItems() as $key => $node) {
                $results['rows'][] = [
                    'uuid' => $key,
                    'name' => (string)$node->name
                ];
            }
            return $results;
        }
        return ['status' => 'failed'];
    }

    public function searchClientAction()
    {
        $servers = $this->request->get('servers');
        $filter_funct = function ($record) use ($servers) {
            return empty($servers) || array_intersect(explode(',', $record->servers), $servers);
        };

        return $this->searchBase('clients.client', null, null, $filter_funct);
    }

    public function getClientAction($uuid = null)
    {
        return $this->getBase('client', 'clients.client', $uuid);
    }

    public function addClientAction()
    {
        return $this->setClientAction(null);
    }

    public function delClientAction($uuid)
    {
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $mdl = new Server();
            foreach ($mdl->servers->server->iterateItems() as $key => $node) {
                $peers = array_filter(explode(',', (string)$node->peers));
                if (in_array($uuid, $peers)) {
                    $node->peers = implode(',', array_diff($peers, [$uuid]));
                }
            }
            $mdl->serializeToConfig(false, true);
        }
        return $this->delBase('clients.client', $uuid);
    }

    public function setClientAction($uuid)
    {
        $add_uuid = null;
        if (!empty($this->request->getPost(static::$internalModelName)) && $this->request->isPost()) {
            $servers = [];
            if (!empty($this->request->getPost(static::$internalModelName)['servers'])) {
                $servers = explode(',', $this->request->getPost(static::$internalModelName)['servers']);
            }
            Config::getInstance()->lock();
            $mdl = new Server();
            if (empty($uuid)) {
                $uuid = $mdl->servers->generateUUID();
                $add_uuid = $uuid;
            }
            foreach ($mdl->servers->server->iterateItems() as $key => $node) {
                $peers = array_filter(explode(',', (string)$node->peers));
                if (in_array($uuid, $peers) && !in_array($key, $servers)) {
                    $node->peers = implode(',', array_diff($peers, [$uuid]));
                } elseif (!in_array($uuid, $peers) && in_array($key, $servers)) {
                    $node->peers = implode(',', array_merge($peers, [$uuid]));
                }
            }
            $mdl->serializeToConfig(false, true);

            // Auto-append CIDR netmask (/32 for IPv4, /128 for IPv6) if user omitted it
            $postData = $this->request->getPost(static::$internalModelName);
            if (!empty($postData['tunneladdress'])) {
                $addrs = [];
                foreach (explode(',', $postData['tunneladdress']) as $raw_ip) {
                    $raw_ip = trim($raw_ip);
                    if ($raw_ip !== '') {
                        if (!str_contains($raw_ip, '/')) {
                            $raw_ip .= str_contains($raw_ip, ':') ? '/128' : '/32';
                        }
                        $addrs[] = $raw_ip;
                    }
                }
                $_POST[static::$internalModelName]['tunneladdress'] = implode(',', $addrs);
            }
        }
        $result = $this->setBase('client', 'clients.client', $uuid);
        if (!empty($add_uuid) && $result['result'] == 'saved') {
            $result['uuid'] = $add_uuid;
        }
        return $result;
    }

    public function toggleClientAction($uuid)
    {
        return $this->toggleBase('clients.client', $uuid);
    }

    public function getClientBuilderAction()
    {
        return $this->getBase('configbuilder', 'clients.client', null);
    }

    public function addClientBuilderAction()
    {
        $uuid = null;
        if ($this->request->isPost() && !empty($this->request->getPost('configbuilder'))) {
            Config::getInstance()->lock();
            $mdl = new Server();
            $uuid = $this->getModel()->clients->generateUUID();
            $server = $this->request->getPost('configbuilder')['server'] ?? null;
            if (!empty($server)) {
                foreach ($mdl->servers->server->iterateItems() as $key => $node) {
                    if ($key == $server) {
                        $peers = array_filter(explode(',', (string)$node->peers));
                        $node->peers = implode(',', array_merge($peers, [$uuid]));
                        break;
                    }
                }
                $mdl->serializeToConfig(false, true);
            }

            // Auto-append CIDR netmask (/32 for IPv4, /128 for IPv6) if user omitted it
            $postData = $this->request->getPost('configbuilder');
            if (!empty($postData['tunneladdress'])) {
                $addrs = [];
                foreach (explode(',', $postData['tunneladdress']) as $raw_ip) {
                    $raw_ip = trim($raw_ip);
                    if ($raw_ip !== '') {
                        if (!str_contains($raw_ip, '/')) {
                            $raw_ip .= str_contains($raw_ip, ':') ? '/128' : '/32';
                        }
                        $addrs[] = $raw_ip;
                    }
                }
                $_POST['configbuilder']['tunneladdress'] = implode(',', $addrs);
            }
        }

        return $this->setBase('configbuilder', 'clients.client', $uuid);
    }

    public function getServerInfoAction($uuid = null)
    {
        $result = ['status' => 'failed'];
        if ($this->request->isGet()) {
            $peers = [];
            $subnets = [];
            $used_addresses = [];

            foreach ((new Server())->servers->server->iterateItems() as $key => $node) {
                if ($key == $uuid) {
                    $peers = array_filter(explode(',', (string)$node->peers));
                    $result['endpoint'] = (string)$node->endpoint;
                    $result['peer_dns'] = (string)$node->peer_dns;
                    $result['allowed_ips'] = (string)$node->allowed_ips;
                    $result['mtu'] = (string)$node->mtu;
                    $result['pubkey'] = (string)$node->pubkey;

                    // AmneziaWG 3.1 obfuscation parameters to inherit into Peer Generator
                    $awgFields = [
                        'jc', 'jmin', 'jmax',
                        's1', 's2', 's3', 's4',
                        'h1', 'h2', 'h3', 'h4',
                        'i1', 'i2', 'i3', 'i4', 'i5',
                        'header_protection_key',
                        'content_padding_addition',
                        'rekey_after_time',
                        'rekey_timeout',
                        'reject_after_time',
                        'keepalive_timeout',
                        'max_handshake_attempts',
                        'random_trailers',
                        'disable_cookies',
                    ];
                    foreach ($awgFields as $field) {
                        $result[$field] = (string)$node->$field;
                    }

                    foreach (array_filter(explode(',', (string)$node->tunneladdress)) as $addr) {
                        $addr = trim($addr);
                        $proto = str_contains($addr, ':') ? 'inet6' : 'inet';
                        if (!isset($subnets[$proto])) {
                            $subnets[$proto] = $addr;
                        }
                        $ip_part = explode('/', $addr)[0];
                        $packed = @inet_pton($ip_part);
                        if ($packed !== false) {
                            $used_addresses[] = inet_ntop($packed);
                        }
                    }
                    foreach ($peers as $peer) {
                        $this_peer = $this->getModel()->getNodeByReference('clients.client.' . $peer);
                        if ($this_peer != null) {
                            foreach (array_filter(explode(',', (string)$this_peer->tunneladdress)) as $addr) {
                                $addr = trim($addr);
                                $ip_part = explode('/', $addr)[0];
                                $packed = @inet_pton($ip_part);
                                if ($packed !== false) {
                                    $used_addresses[] = inet_ntop($packed);
                                }
                            }
                        }
                    }
                    $tunneladdress = [];
                    foreach ($subnets as $cidr) {
                        $cidr = trim($cidr);
                        if (!str_contains($cidr, '/')) {
                            continue;
                        }
                        foreach (Util::cidrRangeIterator($cidr) as $addr) {
                            if (!in_array($addr, $used_addresses)) {
                                $netmask = str_contains($addr, ':') ? '128' : '32';
                                $tunneladdress[] = $addr . '/' . $netmask;
                                break;
                            }
                        }
                    }
                    $result['address'] = implode(',', $tunneladdress);
                    $result['status'] = 'ok';
                    break;
                }
            }
        }
        return $result;
    }
}

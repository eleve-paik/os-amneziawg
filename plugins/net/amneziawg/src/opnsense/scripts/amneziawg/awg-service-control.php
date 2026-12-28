#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2023-2024 Deciso B.V.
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

require_once('script/load_phalcon.php');
require_once('util.inc');
require_once('config.inc');
require_once('interfaces.inc');
require_once('system.inc');
require_once('plugins.inc.d/amneziawg.inc');

/**
 * collect carp status per vhid
 */
function get_vhid_status()
{
    $vhids = [];
    foreach ((new OPNsense\Interfaces\Vip())->vip->iterateItems() as $id => $item) {
        if ($item->mode == 'carp') {
            $vhids[$id] = ['status' => 'DISABLED', 'vhid' => (string)$item->vhid];
        }
    }
    foreach (legacy_interfaces_details() as $ifdata) {
        if (!empty($ifdata['carp'])) {
            foreach ($ifdata['carp'] as $data) {
                foreach ($vhids as $id => &$item) {
                    if ($item['vhid'] == $data['vhid']) {
                        $item['status'] = $data['status'];
                    }
                }
            }
        }
    }
    return $vhids;
}

/**
 * Track injected routes per instance so removed/modified peer routes are cleaned up on reload
 */
function awg_routes_path($ifname)
{
    return "/usr/local/etc/amneziawg/{$ifname}.routes";
}

function awg_load_routes($ifname)
{
    $path = awg_routes_path($ifname);
    if (!file_exists($path)) {
        return [];
    }
    $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    return is_array($lines) ? $lines : [];
}

function awg_save_routes($ifname, array $routes)
{
    $path = awg_routes_path($ifname);
    $unique = array_values(array_unique($routes));
    @file_put_contents($path, empty($unique) ? '' : (implode("\n", $unique) . "\n"));
    @chmod($path, 0600);
}

function awg_delete_tracked_routes($ifname, array $routes)
{
    foreach ($routes as $entry) {
        $parts = explode('|', $entry, 3);
        if (count($parts) !== 3) {
            continue;
        }
        list($proto, $dest, $kind) = $parts;
        if ($kind === 'gw') {
            $ipprefix = $proto === 'inet' ? '-4' : '-6';
            mwexecfm('/sbin/route -q -n delete %s %s -iface %s', [$ipprefix, $dest, $ifname]);
        } elseif ($proto === 'inet' || $proto === 'inet6') {
            mwexecfm('/sbin/route -q -n delete -%s %s -interface %s', [$proto, $dest, $ifname]);
        }
    }
}

/**
 * Verify that the amneziawg-go daemon PID actually bound its configured UDP listen port.
 * Catches asynchronous bind failures (e.g. external port collision with wg0/OpenVPN/Unbound)
 * after ifconfig up triggers upLocked() in amneziawg-go.
 */
function awg_verify_udp_bind($pid_path, $port)
{
    $port = (int)$port;
    if ($port <= 0 || !file_exists($pid_path)) {
        return true;
    }
    $pid = trim((string)@file_get_contents($pid_path));
    if (!ctype_digit($pid)) {
        return false;
    }
    for ($i = 0; $i < 6; $i++) {
        $out = [];
        @exec(sprintf('/usr/bin/sockstat -46l -p %d -P udp 2>/dev/null', $port), $out);
        foreach ($out as $line) {
            if (preg_match('/^\S+\s+\S+\s+' . preg_quote($pid, '/') . '\s+/', $line) === 1) {
                return true;
            }
        }
        usleep(50000);
    }
    return false;
}

/**
 * mimic wg-quick behaviour, bound to our AmneziaWG 3.1 config
 */
function awg_start($server, $fhandle, $ifcfgflag = 'up', $reload = false)
{
    $ifname = (string)$server->interface;
    $cnf_path = (string)$server->cnfFilename;
    $sock_path = (string)$server->sockFilename;
    $debug = (string)$server->debug === '1';

    if (!file_exists($cnf_path) || filesize($cnf_path) === 0) {
        syslog(LOG_ERR, "amneziawg instance {$server->name} ({$ifname}) skipped: configuration file missing or empty");
        return;
    }
    @chmod($cnf_path, 0600);

    if (amneziawg_ensure_device($ifname, $debug)) {
        $reload = true;
    }

    if (!does_interface_exist($ifname) || !amneziawg_socket_alive($sock_path)) {
        syslog(LOG_ERR, "amneziawg instance {$server->name} ({$ifname}) failed to initialize device");
        return;
    }

    $sync_rc = mwexecf(
        '/usr/local/opnsense/scripts/amneziawg/awg_uapi.py syncconf %s %s',
        [$ifname, $cnf_path]
    );
    if ($sync_rc != 0) {
        syslog(LOG_ERR, "amneziawg instance {$server->name} ({$ifname}) UAPI syncconf failed (exit {$sync_rc})");
        return;
    }

    foreach ($server->tunneladdress->getValues() as $alias) {
        $proto = strpos($alias, ':') === false ? 'inet' : 'inet6';
        mwexecf('/sbin/ifconfig %s %s %s alias', [$ifname, $proto, $alias]);
    }
    if (!empty((string)$server->mtu)) {
        mwexecf('/sbin/ifconfig %s mtu %s', [$ifname, (string)$server->mtu]);
    }

    $desired_routes = [];
    if (empty((string)$server->disableroutes)) {
        $peers = $server->peers->getValues();
        $routes_to_add = $routes_to_skip = ['inet' => [], 'inet6' => []];

        foreach ($server->tunneladdress->getValues() as $alias) {
            $ipproto = strpos($alias, ':') === false ? 'inet' : 'inet6';
            $alias = explode('/', $alias);
            $alias = ($ipproto == 'inet' ? gen_subnet($alias[0], $alias[1]) :
                gen_subnetv6($alias[0], $alias[1])) . "/{$alias[1]}";
            $routes_to_skip[$ipproto][] = $alias;
        }

        foreach ((new OPNsense\Amneziawg\Client())->clients->client->iterateItems() as $key => $client) {
            if (empty((string)$client->enabled) || !in_array($key, $peers)) {
                continue;
            }
            foreach ($client->tunneladdress->getValues() as $address) {
                $ipproto = strpos($address, ':') === false ? 'inet' : 'inet6';
                $address = explode('/', $address);
                $address = ($ipproto == 'inet' ? gen_subnet($address[0], $address[1]) :
                    gen_subnetv6($address[0], $address[1])) . "/{$address[1]}";
                if (str_ends_with(trim($address), '/0')) {
                    if ($ipproto == 'inet') {
                        array_push($routes_to_add[$ipproto], '0.0.0.0/1', '128.0.0.0/1');
                    } else {
                        array_push($routes_to_add[$ipproto], '::/1', '8000::/1');
                    }
                } elseif (!in_array($address, $routes_to_skip[$ipproto])) {
                    $routes_to_add[$ipproto][] = $address;
                }
            }
        }
        foreach ($routes_to_add as $ipproto => $routes) {
            foreach (array_unique($routes) as $route) {
                $desired_routes[] = "{$ipproto}|{$route}|net";
            }
        }
    } elseif (!empty((string)$server->gateway)) {
        $gw_proto = strpos((string)$server->gateway, ':') === false ? 'inet' : 'inet6';
        $desired_routes[] = "{$gw_proto}|" . (string)$server->gateway . "|gw";
    }

    $prev_routes = awg_load_routes($ifname);
    $stale_routes = array_diff($prev_routes, $desired_routes);
    if (!empty($stale_routes)) {
        awg_delete_tracked_routes($ifname, $stale_routes);
    }

    $routes_to_apply = $reload ? $desired_routes : array_diff($desired_routes, $prev_routes);
    foreach ($routes_to_apply as $entry) {
        list($proto, $dest, $kind) = explode('|', $entry, 3);
        if ($kind === 'gw') {
            $ipprefix = $proto === 'inet' ? '-4' : '-6';
            mwexecf('/sbin/route -q -n add %s %s -iface %s', [$ipprefix, $dest, $ifname]);
        } else {
            mwexecf('/sbin/route -q -n add -%s %s -interface %s', [$proto, $dest, $ifname]);
        }
    }
    awg_save_routes($ifname, $desired_routes);

    if ($reload) {
        interfaces_restart_by_device(false, [$ifname]);
    }

    mwexecf('/sbin/ifconfig %s %s', [$ifname, $ifcfgflag]);

    $listen_port = trim((string)$server->port);
    if ($ifcfgflag === 'up' && $listen_port !== '' && !awg_verify_udp_bind((string)$server->pidFilename, $listen_port)) {
        syslog(
            LOG_ERR,
            "amneziawg instance {$server->name} ({$ifname}) failed to bind UDP port {$listen_port} " .
            "(port may already be in use by another service); stopping instance"
        );
        awg_stop($server);
        clear_stat_handle($fhandle);
        return;
    }

    fseek($fhandle, 0);
    ftruncate($fhandle, 0);
    fwrite($fhandle, @md5_file($cnf_path) . '|' . awg_reconfigure_hash($server) . '|' . ($debug ? '1' : '0'));

    syslog(LOG_NOTICE, "amneziawg instance {$server->name} ({$ifname}) started");
}

/**
 * stop amneziawg tunnel cleanly via shared device helper
 */
function awg_stop($server)
{
    $ifname = (string)$server->interface;
    @unlink(awg_routes_path($ifname));
    amneziawg_stop_device($ifname);
    syslog(LOG_NOTICE, "amneziawg instance {$server->name} ({$ifname}) stopped");
}

/**
 * Calculate a deterministic hash of interface-level parameters that require address flush/reload.
 * Peer/route changes are handled incrementally via differential UAPI syncconf and .routes tracking.
 */
function awg_reconfigure_hash($server)
{
    return md5(
        sprintf(
            '%s|%s|%s|%s',
            $server->tunneladdress,
            $server->mtu,
            $server->gateway,
            $server->disableroutes
        )
    );
}

function get_stat_hash($fhandle)
{
    fseek($fhandle, 0);
    $payload = stream_get_contents($fhandle) ?? '';
    $parts = explode('|', trim($payload));
    return [
        'file' => $parts[0] ?? '',
        'interface' => $parts[1] ?? '',
        'debug' => $parts[2] ?? '',
    ];
}

function clear_stat_handle($fhandle)
{
    fseek($fhandle, 0);
    ftruncate($fhandle, 0);
}

$opts = getopt('ah', [], $optind);
$args = array_slice($argv, $optind);

openlog('amneziawg', LOG_ODELAY, LOG_AUTH);

if (isset($opts['h']) || empty($args) || !in_array($args[0], ['start', 'stop', 'restart', 'configure', 'status'])) {
    echo "Usage: awg-service-control.php [-a] [-h] [stop|start|restart|configure|status] [uuid|vhid]\n\n";
    echo "\t-a all instances\n";
} elseif (isset($opts['a']) || !empty($args[1])) {
    $server_id = $vhid = null;
    if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $args[1] ?? '') == 1) {
        $server_id = $args[1];
    } elseif (!empty($args[1])) {
        $vhid = explode('@', $args[1])[0];
    }

    $action = $args[0];

    if ($action === 'status') {
        $running = 0;
        if (!(new OPNsense\Amneziawg\General())->enabled->isEmpty()) {
            foreach ((new OPNsense\Amneziawg\Server())->servers->server->iterateItems() as $key => $node) {
                if (empty((string)$node->enabled)) {
                    continue;
                } elseif ($server_id != null && $key != $server_id) {
                    continue;
                }
                $ifname = (string)$node->interface;
                if (does_interface_exist($ifname) && amneziawg_socket_alive((string)$node->sockFilename)) {
                    $running++;
                }
            }
        }
        echo $running > 0 ? "amneziawg is running.\n" : "amneziawg is not running.\n";
        exit(0);
    }

    if (!is_dir('/usr/local/etc/amneziawg')) {
        @mkdir('/usr/local/etc/amneziawg', 0750, true);
    }

    $server_devs = [];
    $recreated_any = false;
    if (!(new OPNsense\Amneziawg\General())->enabled->isEmpty()) {
        $vhids = get_vhid_status();
        foreach ((new OPNsense\Amneziawg\Server())->servers->server->iterateItems() as $key => $node) {
            $carp_depend_on = (string)$node->carp_depend_on;
            if (empty((string)$node->enabled)) {
                continue;
            } elseif ($server_id != null && $key != $server_id) {
                continue;
            } elseif ($vhid != null && (!empty($vhids[$carp_depend_on]) && $vhids[$carp_depend_on]['vhid'] != $vhid)) {
                continue;
            }

            $carp_if_flag = 'up';
            if (!empty($vhids[$carp_depend_on]) && $vhids[$carp_depend_on]['status'] != 'MASTER') {
                $carp_if_flag = 'down';
            }
            $ifname = (string)$node->interface;
            $server_devs[] = $ifname;
            $statHandle = fopen((string)$node->statFilename, 'a+e');
            @chmod((string)$node->statFilename, 0600);
            if (flock($statHandle, LOCK_EX)) {
                $ifdetails = legacy_interfaces_details($ifname);
                $device_active = !empty($ifdetails[$ifname]) ||
                    amneziawg_socket_alive((string)$node->sockFilename) ||
                    isvalidpid((string)$node->pidFilename);

                switch ($action) {
                    case 'stop':
                        awg_stop($node);
                        clear_stat_handle($statHandle);
                        break;
                    case 'start':
                        if ($carp_if_flag === 'down') {
                            if ($device_active) {
                                awg_stop($node);
                            }
                            clear_stat_handle($statHandle);
                            syslog(
                                LOG_NOTICE,
                                "amneziawg instance {$node->name} ({$ifname}) kept stopped: CARP VHID not MASTER"
                            );
                        } else {
                            awg_start($node, $statHandle, $carp_if_flag);
                        }
                        break;
                    case 'restart':
                        awg_stop($node);
                        clear_stat_handle($statHandle);
                        if ($carp_if_flag === 'down') {
                            syslog(
                                LOG_NOTICE,
                                "amneziawg instance {$node->name} ({$ifname}) kept stopped after restart: CARP VHID not MASTER"
                            );
                        } else {
                            awg_start($node, $statHandle, $carp_if_flag);
                        }
                        break;
                    case 'configure':
                        $ifstatus = '-';
                        if (!empty($ifdetails[$ifname])) {
                            $ifstatus = in_array('up', $ifdetails[$ifname]['flags']) ? 'up' : 'down';
                        }

                        if (!empty($carp_depend_on) && !empty($vhid)) {
                            syslog(
                                LOG_NOTICE,
                                sprintf(
                                    "AmneziaWG configure event instance %s (%s) vhid: %s carp: %s interface: %s",
                                    $node->name,
                                    $ifname,
                                    $vhid,
                                    !empty($vhids[$carp_depend_on]) ? $vhids[$carp_depend_on]['status'] : '-',
                                    $ifstatus
                                )
                            );
                        }

                        if ($carp_if_flag === 'down') {
                            /*
                             * On CARP BACKUP/INIT nodes, shut down the userspace daemon completely instead
                             * of calling ifconfig alias/route add (which triggers FreeBSD SIOCAIFADDR IFF_UP
                             * and leaks keepalives/routes from the standby node).
                             */
                            if ($device_active) {
                                syslog(
                                    LOG_NOTICE,
                                    "amneziawg instance {$node->name} ({$ifname}) stopping: CARP VHID not MASTER"
                                );
                                awg_stop($node);
                                $recreated_any = true;
                            }
                            clear_stat_handle($statHandle);
                            break;
                        }

                        $stat_hash = get_stat_hash($statHandle);
                        $cur_debug = (string)$node->debug === '1' ? '1' : '0';
                        $debug_changed = $stat_hash['debug'] !== '' && $stat_hash['debug'] !== $cur_debug;

                        if (
                            @md5_file((string)$node->cnfFilename) != $stat_hash['file'] ||
                            empty($ifdetails[$ifname]) ||
                            !amneziawg_socket_alive((string)$node->sockFilename) ||
                            $debug_changed
                        ) {
                            $reload = false;
                            if (empty($ifdetails[$ifname])) {
                                $recreated_any = true;
                            }

                            if ($debug_changed && !empty($ifdetails[$ifname])) {
                                /* amneziawg-go reads LOG_LEVEL only at startup, so restart daemon to apply debug toggle */
                                syslog(
                                    LOG_NOTICE,
                                    "amneziawg instance {$node->name} ({$ifname}) " .
                                    "debug log setting changed; restarting daemon."
                                );
                                awg_stop($node);
                                $reload = true;
                                $recreated_any = true;
                            } elseif ($stat_hash['interface'] != awg_reconfigure_hash($node)) {
                                if (!empty($ifdetails[$ifname])) {
                                    syslog(
                                        LOG_NOTICE,
                                        "amneziawg instance {$node->name} ({$ifname}) " .
                                        "interface settings changed; flushing addresses for reload."
                                    );
                                    interfaces_addresses_flush($ifname, 4, $ifdetails);
                                    interfaces_addresses_flush($ifname, 6, $ifdetails);
                                }
                                $reload = true;
                            }

                            awg_start($node, $statHandle, $carp_if_flag, $reload);
                        } elseif ($ifstatus != $carp_if_flag) {
                            syslog(
                                LOG_NOTICE,
                                "amneziawg instance {$node->name} ({$ifname}) " .
                                "switching to " . strtoupper($carp_if_flag)
                            );

                            mwexecf('/sbin/ifconfig %s %s', [$ifname, $carp_if_flag]);
                        }
                        break;
                }
                flock($statHandle, LOCK_UN);
            }
            fclose($statHandle);
        }
    }

    $cleaned_any = false;
    if ($server_id == null && $vhid == null) {
        $candidates = array_merge(
            glob('/usr/local/etc/amneziawg/awg*') ?: [],
            glob('/var/run/amneziawg/awg*.sock') ?: [],
            glob('/var/run/amneziawg/awg*.pid') ?: []
        );
        $orphan_devs = [];
        foreach ($candidates as $filename) {
            $this_dev = explode('.', basename($filename))[0];
            if (preg_match('/^awg[0-9]{1,4}$/', $this_dev) && !in_array($this_dev, $server_devs)) {
                $orphan_devs[$this_dev] = true;
            }
        }
        foreach (array_keys($orphan_devs) as $this_dev) {
            @unlink("/usr/local/etc/amneziawg/{$this_dev}.conf");
            @unlink("/usr/local/etc/amneziawg/{$this_dev}.stat");
            @unlink("/usr/local/etc/amneziawg/{$this_dev}.routes");
            amneziawg_stop_device($this_dev);
            $cleaned_any = true;
        }
    }

    if ((count($server_devs) && $action == 'restart') || $cleaned_any || $recreated_any) {
        configd_run('filter reload');
    }
}

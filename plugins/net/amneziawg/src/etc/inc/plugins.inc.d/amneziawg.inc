<?php

/*
 * Copyright (C) 2023-2024 Deciso B.V.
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

function amneziawg_enabled()
{
    return (string)(new \OPNsense\Amneziawg\General())->enabled == '1';
}

/**
 * Probe whether the amneziawg-go UAPI unix domain socket is actively listening.
 */
function amneziawg_socket_alive($sock_path)
{
    if (!file_exists($sock_path)) {
        return false;
    }
    $fp = @stream_socket_client("unix://{$sock_path}", $errno, $errstr, 1);
    if ($fp !== false) {
        fclose($fp);
        return true;
    }
    return false;
}

/**
 * Gracefully stop a running amneziawg-go instance and clean up its socket, pidfile, and TUN device.
 * All waits are strictly bounded so shutdown/restart can never hang boot or configd.
 */
function amneziawg_stop_device($ifname)
{
    if (!preg_match('/^awg[0-9]{1,4}$/', $ifname)) {
        return;
    }

    $sock_path = "/var/run/amneziawg/{$ifname}.sock";
    $pid_path = "/var/run/amneziawg/{$ifname}.pid";

    /* Unlinking the UAPI socket triggers kqueue-driven graceful exit in amneziawg-go */
    if (file_exists($sock_path)) {
        @unlink($sock_path);
        for ($i = 0; $i < 20; $i++) {
            if (!does_interface_exist($ifname) && !isvalidpid($pid_path)) {
                break;
            }
            usleep(50000);
        }
    }

    /* Bounded fallback termination via pidfile if daemon did not exit on socket removal */
    if (isvalidpid($pid_path)) {
        killbypid($pid_path, 'TERM', false);
        for ($i = 0; $i < 10; $i++) {
            if (!isvalidpid($pid_path)) {
                break;
            }
            usleep(50000);
        }
        if (isvalidpid($pid_path)) {
            killbypid($pid_path, 'KILL', false);
            usleep(50000);
        }
    }

    if (file_exists($pid_path) && !isvalidpid($pid_path)) {
        @unlink($pid_path);
    }

    if (does_interface_exist($ifname)) {
        legacy_interface_destroy($ifname);
    }
}

/**
 * Ensure the userspace amneziawg-go daemon has created the TUN device and active UAPI socket.
 *
 * IMPORTANT:
 * We MUST launch amneziawg-go via FreeBSD's `/usr/sbin/daemon -S -T amneziawg -f -p <pid>`
 * with `WG_PROCESS_FOREGROUND=1` and `-f`.
 * Invoking `amneziawg-go` directly via `mwexecf()` with `LOG_LEVEL` set causes its self-forked
 * child to inherit PHP `exec()`'s stdout/stderr pipe write-ends forever, deadlocking `rc.bootup`
 * and `configd`. Using `daemon(8) -f` detaches stdin/stdout/stderr cleanly via `setsid()` and
 * `/dev/null`, returning immediately while routing child logs via `-S` to syslog.
 *
 * @return bool true if a new device was freshly created, false otherwise
 */
function amneziawg_ensure_device($ifname, $debug = false)
{
    if (!preg_match('/^awg[0-9]{1,4}$/', $ifname)) {
        return false;
    }

    $bin_path = '/usr/local/bin/amneziawg-go';
    $run_dir = '/var/run/amneziawg';
    $sock_path = "{$run_dir}/{$ifname}.sock";
    $pid_path = "{$run_dir}/{$ifname}.pid";

    if (does_interface_exist($ifname) && amneziawg_socket_alive($sock_path)) {
        return false;
    }

    if (!is_executable($bin_path)) {
        syslog(LOG_ERR, "amneziawg: binary not found or not executable at {$bin_path}");
        return false;
    }

    if (!is_dir($run_dir)) {
        @mkdir($run_dir, 0755, true);
    }

    /* Scrub any stale process, socket, or zombie TUN interface before starting fresh */
    amneziawg_stop_device($ifname);

    $log_level = $debug ? 'verbose' : 'error';
    $rc = mwexecf(
        '/usr/sbin/daemon -S -T amneziawg -f -p %s /usr/bin/env WG_PROCESS_FOREGROUND=1 LOG_LEVEL=%s %s -f %s',
        [$pid_path, $log_level, $bin_path, $ifname]
    );
    if ($rc != 0) {
        syslog(LOG_ERR, "amneziawg: failed to launch daemon for {$ifname} (exit code {$rc})");
        return false;
    }

    for ($i = 0; $i < 40; $i++) {
        if (does_interface_exist($ifname) && amneziawg_socket_alive($sock_path)) {
            break;
        }
        /* Early abort if process died immediately after launch */
        if ($i >= 5 && !isvalidpid($pid_path) && !does_interface_exist($ifname)) {
            break;
        }
        usleep(50000);
    }

    if (!does_interface_exist($ifname) || !amneziawg_socket_alive($sock_path)) {
        syslog(LOG_ERR, "amneziawg: timed out waiting for {$ifname} TUN device and UAPI socket");
        amneziawg_stop_device($ifname);
        return false;
    }

    mwexecf('/sbin/ifconfig %s group amneziawg', [$ifname]);
    return true;
}

function amneziawg_services()
{
    $services = [];

    if (!amneziawg_enabled()) {
        return $services;
    }

    foreach ((new OPNsense\Amneziawg\Server())->servers->server->iterateItems() as $key => $node) {
        if (!empty((string)$node->enabled)) {
            $services[] = [
                'description' => 'AmneziaWG ' . htmlspecialchars($node->name),
                'pidfile' => (string)$node->pidFilename,
                'configd' => [
                    'start' => ["amneziawg start {$key}"],
                    'restart' => ["amneziawg restart {$key}"],
                    'stop' => ["amneziawg stop {$key}"],
                ],
                'name' => 'amneziawg',
                'id' => $key,
            ];
        }
    }

    return $services;
}

function amneziawg_syslog()
{
    return [
        'amneziawg' => ['facility' => ['amneziawg']]
    ];
}

function amneziawg_interfaces()
{
    $interfaces = [];

    if (!amneziawg_enabled()) {
        return $interfaces;
    }

    $interfaces['amneziawg'] = [
        'descr' => gettext('AmneziaWG (Group)'),
        'if' => 'amneziawg',
        'virtual' => true,
        'enable' => true,
        'type' => 'group',
        'networks' => [],
    ];

    return $interfaces;
}

function amneziawg_xmlrpc_sync()
{
    $result = [];

    $result['id'] = 'amneziawg';
    $result['section'] = 'OPNsense.amneziawg';
    $result['description'] = gettext('AmneziaWG');
    $result['services'] = ['amneziawg'];

    return [$result];
}

function amneziawg_devices()
{
    $names = [];
    foreach ((new OPNsense\Amneziawg\Server())->servers->server->iterateItems() as $key => $node) {
        if (!empty((string)$node->enabled)) {
            $names[(string)$node->interface] = [
                'descr' => sprintf('%s (AmneziaWG - %s)', (string)$node->interface, (string)$node->name),
                'ifdescr' => (string)$node->name,
                'name' => (string)$node->interface
            ];
        }
    }
    return [[
        'function' => 'amneziawg_prepare',
        'typedescr' => gettext('AmneziaWG'),
        'configurable' => false,
        'spoofmac' => false,
        'type' => 'amneziawg',
        'volatile' => true,
        'pattern' => '^awg',
        'names' => $names,
    ]];
}

function amneziawg_prepare($device)
{
    if (!amneziawg_enabled()) {
        return null;
    }

    foreach ((new OPNsense\Amneziawg\Server())->servers->server->iterateItems() as $node) {
        if ($device != (string)$node->interface || empty((string)$node->enabled)) {
            continue;
        }

        /* deleting the stat file marks the interface for eventual reconfiguration */
        @unlink((string)$node->statFilename);

        amneziawg_ensure_device($device, (string)$node->debug === '1');

        return does_interface_exist($device) ? $device : null;
    }

    return null;
}

function amneziawg_configure()
{
    return [
        'newwanip' => ['amneziawg_sync'],
        'vpn' => ['amneziawg_configure_do'],
    ];
}

function amneziawg_configure_do($verbose = false)
{
    if (!amneziawg_enabled()) {
        return;
    }

    service_log('Configuring AmneziaWG VPN...', $verbose);

    configd_run('amneziawg configure');

    service_log("done.\n", $verbose);
}

function amneziawg_sync($verbose = false)
{
    if (!amneziawg_enabled()) {
        return;
    }

    $instances = [];
    foreach ((new OPNsense\Amneziawg\Server())->servers->server->iterateItems() as $node) {
        if (!empty((string)$node->enabled)) {
            $device = (string)$node->interface;
            $config = (string)$node->cnfFilename;
            if (
                file_exists($config) &&
                filesize($config) > 0 &&
                does_interface_exist($device) &&
                amneziawg_socket_alive((string)$node->sockFilename)
            ) {
                $instances[$device] = $config;
            }
        }
    }

    if (!count($instances)) {
        return;
    }

    service_log('Synchronizing AmneziaWG VPN...', $verbose);

    foreach ($instances as $device => $config) {
        mwexecf('/usr/local/opnsense/scripts/amneziawg/awg_uapi.py syncconf %s %s', [$device, $config]);
    }

    service_log("done.\n", $verbose);
}

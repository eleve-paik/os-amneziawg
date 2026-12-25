{#
 # Copyright (c) 2014-2026 Deciso B.V.
 # Copyright (c) 2018 Michael Muenz <m.muenz@gmail.com>
 # Copyright (c) 2026 AmneziaWG Contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1.  Redistributions of source code must retain the above copyright notice,
 #     this list of conditions and the following disclaimer.
 #
 # 2.  Redistributions in binary form must reproduce the above copyright notice,
 #     this list of conditions and the following disclaimer in the documentation
 #     and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
    $( document ).ready(function() {
        const data_get_map = {'frm_general_settings':"/api/amneziawg/general/get"};
        let configbuilder_reference = null;
        let current_server_awg = {};
        mapDataToFormUI(data_get_map).done(function(data){
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });

        /**
         * Pre-flight health check for /usr/local/bin/amneziawg-go binary presence, arch & AWG 3.1 support
         */
        ajaxGet('/api/amneziawg/service/health', {}, function(data, status){
            if (data && data.status && data.status !== 'ok') {
                const $alert = $('#awg_health_alert');
                $alert
                    .removeClass('alert-danger alert-warning')
                    .addClass(data.status === 'outdated' ? 'alert-warning' : 'alert-danger');
                $('#awg_health_msg').text(
                    data.message || '{{ lang._("AmneziaWG userspace daemon health check failed.") }}'
                );
                $alert.show();
            }
        });

        const grid_peers = $("#{{formGridAmneziawgClient['table_id']}}").UIBootgrid({
            search: '/api/amneziawg/client/search_client',
            get: '/api/amneziawg/client/get_client/',
            set: '/api/amneziawg/client/set_client/',
            add: '/api/amneziawg/client/add_client/',
            del: '/api/amneziawg/client/del_client/',
            toggle: '/api/amneziawg/client/toggle_client/',
            options: {
                initialSearchPhrase: getUrlHash('search'),
                requestHandler: function(request){
                    if ( $('#server_filter').val().length > 0) {
                        request['servers'] = $('#server_filter').val();
                    }
                    return request;
                }
            },
            commands: {
                show_peer: {
                    filter: (cell) => !!cell.getData().privkey,
                    classname: "fa fa-fw fa-qrcode",
                    title: "{{ lang._('Open in peer generator') }}",
                    sequence: 1000,
                    method: function(event, cell) {
                        configbuilder_reference = cell.getData();
                        $('a[href="#configbuilder"]').tab('show');
                    }
                }
            },
        });
        grid_peers.on("loaded.rs.jquery.bootgrid", function (e){
            if ($("#server_filter > option").length == 0) {
                ajaxGet('/api/amneziawg/client/list_servers', {}, function(data, status){
                    if (data.rows !== undefined) {
                        for (let i=0; i < data.rows.length ; ++i) {
                            let row = data.rows[i];
                            $("#server_filter").append($("<option/>").val(row.uuid).text(row.name));
                        }
                        $("#server_filter").selectpicker('refresh');
                    }
                });
            }
        });

        $("#{{formGridAmneziawgServer['table_id']}}").UIBootgrid({
            search: '/api/amneziawg/server/search_server',
            get: '/api/amneziawg/server/get_server/',
            set: '/api/amneziawg/server/set_server/',
            add: '/api/amneziawg/server/add_server/',
            del: '/api/amneziawg/server/del_server/',
            toggle: '/api/amneziawg/server/toggle_server/'
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function() {
                const dfObj = new $.Deferred();
                saveFormToEndpoint("/api/amneziawg/general/set", 'frm_general_settings', function(){
                    dfObj.resolve();
                });
                return dfObj;
            }
        });

        /**
         * Move keypair, obfuscation, header protection key, and psk generation buttons inside forms
         */
        $("#control_label_server\\.pubkey").append($("#keygen_div").detach().show());
        $("#keygen").click(function(){
            ajaxGet("/api/amneziawg/server/key_pair", {}, function(data, status){
                if (data.status && data.status === 'ok') {
                    $("#server\\.pubkey").val(data.pubkey);
                    $("#server\\.privkey").val(data.privkey);
                }
            });
        });

        $("#control_label_server\\.jc").append($("#obfgen_div").detach().show());
        $("#obfgen").click(function(){
            ajaxGet("/api/amneziawg/server/obfuscation", {}, function(data, status){
                if (data.status && data.status === 'ok') {
                    const textFields = [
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
                        'max_handshake_attempts'
                    ];
                    textFields.forEach(function(f) {
                        if (data[f] !== undefined) {
                            $("#server\\." + f).val(htmlDecode(data[f]));
                        }
                    });
                    if (!$("#server\\.mtu").val() && data.mtu) {
                        $("#server\\.mtu").val(data.mtu);
                    }
                    $("#server\\.random_trailers").prop('checked', data.random_trailers === '1');
                    $("#server\\.disable_cookies").prop('checked', data.disable_cookies === '1');
                }
            });
        });

        $("#control_label_server\\.header_protection_key").append($("#hpkgen_div").detach().show());
        $("#hpkgen").click(function(){
            ajaxGet("/api/amneziawg/server/hpk", {}, function(data, status){
                if (data.status && data.status === 'ok') {
                    $("#server\\.header_protection_key").val(data.header_protection_key);
                }
            });
        });

        $("#control_label_client\\.psk").append($("#pskgen_div").detach().show());
        $("#pskgen").click(function(){
            ajaxGet("/api/amneziawg/client/psk", {}, function(data, status){
                if (data.status && data.status === 'ok') {
                    $("#client\\.psk").val(data.psk);
                }
            });
        });

        /**
         * Quick instance filter on top
         */
        $("#filter_container").detach().insertAfter('#{{formGridAmneziawgClient["table_id"]}}-header .search');
        $("#server_filter").change(function(){
            $('#{{formGridAmneziawgClient['table_id']}}').bootgrid('reload');
        });

        /**
         * Build the peer config for the peer generator (including AmneziaWG 3.1 parameters)
         */
        function buildPeerConfig(data)
        {
            let rows = [];
            rows.push('[Interface]');
            rows.push('PrivateKey = ' + data.privkey);
            if (data.address) {
                rows.push('Address = ' + data.address);
            }
            if (data.peer_dns) {
                rows.push('DNS = ' + data.peer_dns);
            }
            if (data.mtu) {
                rows.push('MTU = ' + data.mtu);
            }

            const awgMap = [
                ['jc', 'Jc'],
                ['jmin', 'Jmin'],
                ['jmax', 'Jmax'],
                ['s1', 'S1'],
                ['s2', 'S2'],
                ['s3', 'S3'],
                ['s4', 'S4'],
                ['h1', 'H1'],
                ['h2', 'H2'],
                ['h3', 'H3'],
                ['h4', 'H4'],
                ['i1', 'I1'],
                ['i2', 'I2'],
                ['i3', 'I3'],
                ['i4', 'I4'],
                ['i5', 'I5'],
                ['header_protection_key', 'HeaderProtectionKey'],
                ['content_padding_addition', 'ContentPaddingAddition'],
                ['rekey_after_time', 'RekeyAfterTime'],
                ['rekey_timeout', 'RekeyTimeout'],
                ['reject_after_time', 'RejectAfterTime'],
                ['keepalive_timeout', 'KeepaliveTimeout'],
                ['max_handshake_attempts', 'MaxHandshakeAttempts']
            ];
            if (data.awg) {
                awgMap.forEach(function(pair) {
                    const val = data.awg[pair[0]];
                    if (val !== undefined && val !== '') {
                        rows.push(pair[1] + ' = ' + htmlDecode(val));
                    }
                });
                if (data.awg.random_trailers === '1') {
                    rows.push('RandomTrailers = on');
                }
                if (data.awg.disable_cookies === '1') {
                    rows.push('DisableCookies = on');
                }
            }

            rows.push('');
            rows.push('[Peer]');
            rows.push('PublicKey = ' + data.pubkey);
            if (data.psk) {
                rows.push('PresharedKey = ' + data.psk);
            }
            rows.push('Endpoint = ' + data.endpoint);
            rows.push('AllowedIPs = ' + data.allowedips);
            if (data.keepalive) {
                rows.push('PersistentKeepalive = ' + data.keepalive);
            }
            return rows.join("\n");
        }

        /**
         * Load instance information for the peer generator
         */
        function configbuilder_load_server(server_id, callback, update_address = true)
        {
            ajaxGet('/api/amneziawg/client/get_server_info/' + server_id, {}, function(data, status) {
                if (data.status === 'ok') {
                    let endpoint = $("#configbuilder\\.endpoint");
                    let peer_dns = $("#configbuilder\\.peer_dns");
                    let allowed_ips = $("#configbuilder\\.tunneladdress");

                    current_server_awg = data;

                    if (update_address) {
                        $("#configbuilder\\.address").val(data.address);
                    }

                    peer_dns
                        .val(data.peer_dns)
                        .data('org-value', data.peer_dns);

                    endpoint
                        .val(data.endpoint)
                        .data('org-value', data.endpoint)
                        .data('mtu', data.mtu)
                        .data('pubkey', data.pubkey);

                    const allowed_ips_value = data.allowed_ips || "0.0.0.0/0,::/0";
                    allowed_ips
                        .val(allowed_ips_value)
                        .data('org-value', allowed_ips_value);

                    if (callback) {
                        callback();
                    }

                    endpoint.change();
                }
            });
        }

        /**
         * Toggle peer generator reference mode
         */
        function configbuilder_set_reference_mode(enabled, allow_server_switch = false)
        {
            $("#configbuilder\\.name").prop("disabled", enabled);

            [
                "endpoint",
                "peer_dns",
                "tunneladdress",
                "keepalive",
                "pubkey",
                "privkey",
                "psk",
                "address",
                "store_privkey",
                "actions"
            ].forEach(function(field) {
                $("#row_configbuilder\\." + field).toggle(!enabled);
            });
            $("#row_configbuilder\\.servers").toggle(!enabled || allow_server_switch);

            $("#pskgen_cb").toggle(!enabled);
        }

        /**
         * Load an existing peer into the peer generator
         */
        function configbuilder_load_reference(row)
        {
            const server_ids = (row.servers || '').split(',').filter(Boolean);
            const server_id = server_ids[0] || '';
            const allow_switch = server_ids.length > 1;

            $("#configbuilder\\.name").val(row.name);
            $("#configbuilder\\.pubkey").val(row.pubkey);
            $("#configbuilder\\.privkey").val(row.privkey);
            $("#configbuilder\\.psk").val(row.psk);
            $("#configbuilder\\.address").val(row.tunneladdress);
            $("#configbuilder\\.keepalive").val(row.keepalive);

            if (allow_switch) {
                ajaxGet('/api/amneziawg/client/list_servers', {}, function(data, status) {
                    if (data && data.rows) {
                        const $sel = $("#configbuilder\\.servers");
                        $sel.empty();
                        data.rows.forEach(function(srv) {
                            if (server_ids.includes(srv.uuid)) {
                                $sel.append($("<option/>").val(srv.uuid).text(srv.name));
                            }
                        });
                        $sel.val(server_id).selectpicker('refresh');
                    }
                });
            } else {
                $("#configbuilder\\.servers")
                    .val(server_id)
                    .selectpicker('refresh');
            }

            if (server_id) {
                configbuilder_load_server(server_id, function() {
                    configbuilder_set_reference_mode(true, allow_switch);
                }, false);
            } else {
                current_server_awg = {};
                configbuilder_set_reference_mode(true, false);
                configbuilder_update_config();
            }
        }

        /**
         * Peer generator tab hooks
         */
        $("#control_label_configbuilder\\.psk").append($("#pskgen_cb_div").detach().show());
        $("#pskgen_cb").click(function(){
            ajaxGet("/api/amneziawg/client/psk", {}, function(data, status){
                if (data.status && data.status === 'ok') {
                    $("#configbuilder\\.psk").val(data.psk).change();
                }
            });
        });
        $("#configbuilder\\.output").css('max-width', '100%');
        $("#configbuilder\\.output").css('height', '280px');
        $("#configbuilder\\.output").on('input', function() {
            $("#configbuilder\\.qrcode").empty().qrcode($(this).val());
        });

        $("#configbuilder\\.servers").change(function(){
            configbuilder_load_server($(this).val(), null, configbuilder_reference === null);
        });

        $("#btn_configbuilder_cancel").click(function() {
            $('a[href="#peers"]').tab('show');
        });

        $("#btn_configbuilder_save").click(function(){
            if (configbuilder_reference !== null) {
                return;
            }
            let instance_id = $("#configbuilder\\.servers").val();
            let endpoint = $("#configbuilder\\.endpoint");
            let peer_dns = $("#configbuilder\\.peer_dns");
            let allowed_ips = $("#configbuilder\\.tunneladdress");
            let peer = {
                configbuilder: {
                    enabled: '1',
                    name: $("#configbuilder\\.name").val(),
                    pubkey: $("#configbuilder\\.pubkey").val(),
                    privkey: $("#configbuilder\\.store_privkey").prop("checked")
                        ? $("#configbuilder\\.privkey").val()
                        : '',
                    psk: $("#configbuilder\\.psk").val(),
                    tunneladdress: $("#configbuilder\\.address").val(),
                    keepalive: $("#configbuilder\\.keepalive").val(),
                    server: instance_id,
                    endpoint: endpoint.val()
                }
            };
            ajaxCall('/api/amneziawg/client/add_client_builder', peer, function(data, status) {
                if (data.validations) {
                    if (data.validations['configbuilder.tunneladdress']) {
                        data.validations['configbuilder.address'] = data.validations['configbuilder.tunneladdress'];
                        delete data.validations['configbuilder.tunneladdress'];
                    }
                    handleFormValidation("frm_config_builder", data.validations);
                } else {
                    $(document).trigger("settings-changed");
                    if (
                        endpoint.val() != endpoint.data('org-value') ||
                        peer_dns.val() != peer_dns.data('org-value') ||
                        allowed_ips.val() != allowed_ips.data('org-value')
                    ) {
                        let param = {
                            'server': {
                                'endpoint': endpoint.val(),
                                'peer_dns': peer_dns.val(),
                                'allowed_ips': allowed_ips.val()
                            }
                        };
                        ajaxCall('/api/amneziawg/server/set_server/' + instance_id, param, function(data, status){
                            configbuilder_new();
                        });
                    } else {
                        configbuilder_new();
                    }
                }
            });
        });
        $('input[id ^= "configbuilder\\."]').change(configbuilder_update_config);
        $('select[id ^= "configbuilder\\."]').change(configbuilder_update_config);

        function configbuilder_new()
        {
            configbuilder_reference = null;
            current_server_awg = {};
            configbuilder_set_reference_mode(false);

            mapDataToFormUI({'frm_config_builder':"/api/amneziawg/client/get_client_builder"}).done(function(data){
                formatTokenizersUI();
                $('.selectpicker').selectpicker('refresh');
                $("#configbuilder\\.store_privkey").prop("checked", false);
                if (!$("#configbuilder\\.keepalive").val()) {
                    $("#configbuilder\\.keepalive").val("15-30");
                }
                ajaxGet("/api/amneziawg/server/key_pair", {}, function(data, status){
                    if (data.status && data.status === 'ok') {
                        $("#configbuilder\\.pubkey").val(data.pubkey);
                        $("#configbuilder\\.privkey").val(data.privkey).change();
                    }
                });
                clearFormValidation("frm_config_builder");
            });
        }

        function configbuilder_update_config()
        {
            const config = buildPeerConfig({
                privkey: $("#configbuilder\\.privkey").val(),
                address: $("#configbuilder\\.address").val(),
                peer_dns: $("#configbuilder\\.peer_dns").val(),
                mtu: $("#configbuilder\\.endpoint").data('mtu'),
                pubkey: $("#configbuilder\\.endpoint").data('pubkey'),
                psk: $("#configbuilder\\.psk").val(),
                endpoint: $("#configbuilder\\.endpoint").val(),
                allowedips: $("#configbuilder\\.tunneladdress").val(),
                keepalive: $("#configbuilder\\.keepalive").val(),
                awg: current_server_awg
            });

            $("#configbuilder\\.output").val(config).trigger('input');
        }

        const $apply_container = $("#reconfigureAct").closest(".alert.content-box");

        $('a[data-toggle="tab"]').on('shown.bs.tab', function (e) {
            if (e.target.id == 'tab_configbuilder') {
                if (configbuilder_reference !== null) {
                    configbuilder_load_reference(configbuilder_reference);
                    $apply_container.hide();
                } else {
                    configbuilder_new();
                    $apply_container.show();
                }
                $('#frm_general_settings').parent().hide();
            } else {
                configbuilder_reference = null;
                $apply_container.show();
                $('#{{formGridAmneziawgClient['table_id']}}').bootgrid('reload');
                $('#frm_general_settings').parent().show();
            }
        });

        if(window.location.hash != "") {
            $('a[href="' + window.location.hash + '"]').click();
        }
        $('.nav-tabs a').on('shown.bs.tab', function (e) {
            history.pushState(null, null, e.target.hash);
        });
        $(window).on('hashchange', function(e) {
            $('a[href="' + window.location.hash + '"]').click();
        });
    });
</script>

<!-- Pre-flight binary health warning banner (hidden when healthy) -->
<div id="awg_health_alert" class="alert alert-danger" style="display:none; margin-bottom: 12px;" role="alert">
    <i class="fa fa-exclamation-triangle fa-fw"></i>
    <strong>{{ lang._('AmneziaWG Daemon Warning:') }}</strong>
    <span id="awg_health_msg"></span>
</div>

<!-- Navigation bar -->
<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" id="tab_instances" href="#instances">{{ lang._('Instances') }}</a></li>
    <li><a data-toggle="tab" id="tab_peers" href="#peers">{{ lang._('Peers') }}</a></li>
    <li><a data-toggle="tab" id="tab_configbuilder" href="#configbuilder">{{ lang._('Peer generator') }}</a></li>
</ul>

<div class="tab-content content-box tab-content">
    <div id="peers" class="tab-pane fade in">
        <span id="pskgen_div" style="display:none" class="pull-right">
            <button id="pskgen" type="button" class="btn btn-secondary" title="{{ lang._('Generate new psk.') }}" data-toggle="tooltip">
              <i class="fa fa-fw fa-gear"></i>
            </button>
        </span>
        <div class="hidden">
            <div id="filter_container" class="btn-group">
                <select id="server_filter" data-title="{{ lang._('Instances') }}" class="selectpicker" data-live-search="true" data-size="5" multiple data-width="200px">
                </select>
            </div>
        </div>
        {{ partial('layout_partials/base_bootgrid_table', formGridAmneziawgClient + {'command_width':'120'}) }}
    </div>
    <div id="instances" class="tab-pane fade in active">
        <span id="keygen_div" style="display:none" class="pull-right">
            <button id="keygen" type="button" class="btn btn-secondary" title="{{ lang._('Generate new keypair.') }}" data-toggle="tooltip">
              <i class="fa fa-fw fa-gear"></i>
            </button>
        </span>
        <span id="obfgen_div" style="display:none" class="pull-right">
            <button id="obfgen" type="button" class="btn btn-secondary" title="{{ lang._('Generate recommended AmneziaWG 3.1 anti-AI obfuscation parameters.') }}" data-toggle="tooltip">
              <i class="fa fa-fw fa-magic"></i>
            </button>
        </span>
        <span id="hpkgen_div" style="display:none" class="pull-right">
            <button id="hpkgen" type="button" class="btn btn-secondary" title="{{ lang._('Generate new 32-byte Header Protection Key.') }}" data-toggle="tooltip">
              <i class="fa fa-fw fa-gear"></i>
            </button>
        </span>
        {{ partial('layout_partials/base_bootgrid_table', formGridAmneziawgServer)}}
    </div>
    <div id="configbuilder" class="tab-pane fade in">
        <span id="pskgen_cb_div" style="display:none" class="pull-right">
            <button id="pskgen_cb" type="button" class="btn btn-secondary" title="{{ lang._('Generate new psk.') }}" data-toggle="tooltip">
              <i class="fa fa-fw fa-gear"></i>
            </button>
        </span>
        {{ partial("layout_partials/base_form",['fields':formDialogConfigBuilder,'id':'frm_config_builder'])}}
    </div>
</div>
<div class="tab-content content-box tab-content __mt">
    {{ partial("layout_partials/base_form",['fields':generalForm,'id':'frm_general_settings'])}}
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/amneziawg/service/reconfigure'}) }}
{{ partial("layout_partials/base_dialog",['fields':formDialogEditAmneziawgClient,'id':formGridAmneziawgClient['edit_dialog_id'],'label':lang._('Edit peer')])}}
{{ partial("layout_partials/base_dialog",['fields':formDialogEditAmneziawgServer,'id':formGridAmneziawgServer['edit_dialog_id'],'label':lang._('Edit instance')])}}

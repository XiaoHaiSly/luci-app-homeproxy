/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Parsers for Clash (mihomo) and sing-box subscriptions.
 */

'use strict';

import { isEmpty } from 'homeproxy';

/* Map an XHTTP xmux object onto the xhttp_xmux_* UCI options */
function apply_xmux(config, prefix, xmux) {
	if (type(xmux) !== 'object')
		return;

	config[`${prefix}_max_concurrency`] = xmux.maxConcurrency || null;
	config[`${prefix}_max_connections`] = xmux.maxConnections || null;
	config[`${prefix}_c_max_reuse_times`] = xmux.cMaxReuseTimes || null;
	config[`${prefix}_h_max_request_times`] = xmux.hMaxRequestTimes || null;
	config[`${prefix}_h_max_reusable_secs`] = xmux.hMaxReusableSecs || null;
	config[`${prefix}_h_keep_alive_period`] = xmux.hKeepAlivePeriod || null;
};

/* Map the XHTTP "extra" object onto the xhttp_* UCI options */
export function apply_xhttp_extra(config, xhttp_extra, params) {
	config.xhttp_method = xhttp_extra.uplinkHTTPMethod || xhttp_extra.method || params.method || null;
	config.xhttp_domain_strategy = xhttp_extra.domainStrategy || params.domainStrategy || null;
	if (xhttp_extra.headers) {
		config.xhttp_headers = [];
		for (let k, v in xhttp_extra.headers)
			push(config.xhttp_headers, sprintf('%s: %s', k, v));
	}

	config.xhttp_padding_bytes = xhttp_extra.xPaddingBytes || params.paddingBytes || null;
	config.xhttp_no_grpc_header = (xhttp_extra.noGRPCHeader === true || params.noGRPCHeader === '1') ? '1' : null;
	config.xhttp_sc_max_each_post_bytes = xhttp_extra.scMaxEachPostBytes || params.scMaxEachPostBytes || null;
	config.xhttp_sc_min_posts_interval_ms = xhttp_extra.scMinPostsIntervalMs || params.scMinPostsIntervalMs || null;
	config.xhttp_sc_max_buffered_posts = xhttp_extra.scMaxBufferedPosts || null;
	config.xhttp_sc_stream_up_server_secs = xhttp_extra.scStreamUpServerSecs || null;
	config.xhttp_no_sse_header = (xhttp_extra.noSSEHeader === true) ? '1' : null;

	config.xhttp_x_padding_obfs_mode = (xhttp_extra.xPaddingObfsMode === true) ? '1' : null;
	config.xhttp_x_padding_placement = xhttp_extra.xPaddingPlacement || null;
	config.xhttp_x_padding_key = xhttp_extra.xPaddingKey || null;
	config.xhttp_x_padding_header = xhttp_extra.xPaddingHeader || null;
	config.xhttp_x_padding_method = xhttp_extra.xPaddingMethod || null;

	config.xhttp_session_placement = xhttp_extra.sessionPlacement || null;
	config.xhttp_session_key = xhttp_extra.sessionKey || null;

	config.xhttp_seq_placement = xhttp_extra.seqPlacement || null;
	config.xhttp_seq_key = xhttp_extra.seqKey || null;

	config.xhttp_uplink_data_placement = xhttp_extra.uplinkDataPlacement || null;
	config.xhttp_uplink_data_key = xhttp_extra.uplinkDataKey || null;
	config.xhttp_uplink_chunk_size = xhttp_extra.uplinkChunkSize || null;

	if (xhttp_extra.downloadSettings || xhttp_extra.download) {
		let dl = xhttp_extra.downloadSettings || xhttp_extra.download;
		config.xhttp_download_host = dl.host || null;
		config.xhttp_download_path = dl.path || null;
		config.xhttp_download_server = dl.address || dl.server || null;
		config.xhttp_download_server_port = dl.port || dl.server_port || null;
		config.xhttp_download_domain_strategy = dl.domainStrategy || null;
		config.xhttp_download_padding_bytes = dl.xPaddingBytes || null;
		config.xhttp_download_method = dl.uplinkHTTPMethod || dl.method || null;
		config.xhttp_download_no_grpc_header = (dl.noGRPCHeader === true) ? '1' : null;
		config.xhttp_download_no_sse_header = (dl.noSSEHeader === true) ? '1' : null;
		config.xhttp_download_sc_max_each_post_bytes = dl.scMaxEachPostBytes || null;
		config.xhttp_download_sc_min_posts_interval_ms = dl.scMinPostsIntervalMs || null;
		config.xhttp_download_sc_max_buffered_posts = dl.scMaxBufferedPosts || null;
		config.xhttp_download_sc_stream_up_server_secs = dl.scStreamUpServerSecs || null;
		if (dl.tlsSettings || dl.security === 'tls') {
			config.xhttp_download_tls = '1';
			config.xhttp_download_tls_server_name = dl.tlsSettings?.serverName || null;
			const dl_alpn = dl.tlsSettings?.alpn;
			config.xhttp_download_tls_alpn = isEmpty(dl_alpn) ? null :
				((type(dl_alpn) === 'array') ? dl_alpn : split(dl_alpn, ','));
			config.xhttp_download_tls_insecure =
				(dl.tlsSettings?.allowInsecure === true || dl.tlsSettings?.insecure === true) ? '1' : null;
		}
		if (dl.headers) {
			config.xhttp_download_headers = [];
			for (let k, v in dl.headers)
				push(config.xhttp_download_headers, sprintf('%s: %s', k, v));
		}
		config.xhttp_download_x_padding_obfs_mode = (dl.xPaddingObfsMode === true) ? '1' : null;
		config.xhttp_download_x_padding_placement = dl.xPaddingPlacement || null;
		config.xhttp_download_x_padding_key = dl.xPaddingKey || null;
		config.xhttp_download_x_padding_header = dl.xPaddingHeader || null;
		config.xhttp_download_x_padding_method = dl.xPaddingMethod || null;
		config.xhttp_download_session_placement = dl.sessionPlacement || null;
		config.xhttp_download_session_key = dl.sessionKey || null;
		config.xhttp_download_seq_placement = dl.seqPlacement || null;
		config.xhttp_download_seq_key = dl.seqKey || null;
		config.xhttp_download_uplink_data_placement = dl.uplinkDataPlacement || null;
		config.xhttp_download_uplink_data_key = dl.uplinkDataKey || null;
		config.xhttp_download_uplink_chunk_size = dl.uplinkChunkSize || null;
		if (dl.xmux)
			apply_xmux(config, 'xhttp_download_xmux', dl.xmux);
	}

	if (xhttp_extra.xmux)
		apply_xmux(config, 'xhttp_xmux', xhttp_extra.xmux);
};

function str(v) {
	return (v === null || v === '') ? null : sprintf('%s', v);
};

function list(v) {
	if (v === null || v === '')
		return null;
	if (type(v) === 'array')
		return v;
	return split(sprintf('%s', v), ',');
};

function first(v) {
	return (type(v) === 'array') ? v[0] : v;
};

function flag(v) {
	return (v === true || v === 'true' || v === '1') ? '1' : null;
};

function number(v) {
	const m = match(sprintf('%s', v ?? ''), /^[[:space:]]*([0-9]+)/);
	return m ? m[1] : null;
};

/* x-padding-bytes / x_padding_bytes -> xPaddingBytes */
function camel_keys(obj) {
	if (type(obj) !== 'object')
		return obj;

	const fix = {
		noGrpcHeader: 'noGRPCHeader', noSseHeader: 'noSSEHeader', uplinkHttpMethod: 'uplinkHTTPMethod', serverPort: 'server_port'
	};
	let out = {};
	for (let k, v in obj) {
		const parts = split(replace(k, /_/g, '-'), '-');
		let name = parts[0];
		for (let i = 1; i < length(parts); i++)
			name += uc(substr(parts[i], 0, 1)) + substr(parts[i], 1);
		name = fix[name] || name;
		out[name] = (name === 'headers') ? v : camel_keys(v);
	}
	return out;
};

function xhttp_extra_from(opts) {
	const extra = camel_keys(opts || {});
	if (extra.reuseSettings)
		extra.xmux = extra.reuseSettings;

	const dl = extra.downloadSettings || extra.download;
	if (dl) {
		if (dl.reuseSettings)
			dl.xmux = dl.reuseSettings;

		const tls = (type(dl.tls) === 'object') ? dl.tls : null;
		if (dl.tls === true || tls?.enabled === true) {
			dl.security = 'tls';
			dl.tlsSettings = {
				serverName: tls?.serverName || dl.servername,
				alpn: tls?.alpn || dl.alpn,
				insecure: tls?.insecure === true || dl.skipCertVerify === true
			};
		}
	}

	return extra;
};

function apply_ws_early_data(config) {
	if (config.ws_path && match(config.ws_path, /\?ed=/)) {
		const parts = split(config.ws_path, '?ed=');
		config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
		config.websocket_early_data = parts[1];
		config.ws_path = parts[0];
	}
};

function host_header(headers) {
	return headers?.Host || headers?.host;
};

/* Returns false when the transport cannot be used */
function apply_clash_transport(config, proxy) {
	const network = proxy.network;
	if (!network || network === 'tcp')
		return true;

	switch (network) {
	case 'ws': {
		const o = proxy['ws-opts'] || {};
		if (o['v2ray-http-upgrade'] === true) {
			config.transport = 'httpupgrade';
			config.httpupgrade_host = host_header(o.headers);
			config.http_path = o.path;
			break;
		}
		config.transport = 'ws';
		config.ws_path = o.path;
		config.ws_host = host_header(o.headers);
		config.websocket_early_data = str(o['max-early-data']);
		config.websocket_early_data_header = o['early-data-header-name'];
		apply_ws_early_data(config);
		break;
	}
	case 'grpc':
		config.transport = 'grpc';
		config.grpc_servicename = proxy['grpc-opts']?.['grpc-service-name'];
		break;
	case 'h2':
	case 'http': {
		const o = proxy[`${network}-opts`] || {};
		config.transport = 'http';
		config.http_path = first(o.path);
		config.http_host = list(host_header(o.headers) || o.host);
		config.http_method = o.method;
		break;
	}
	case 'xhttp':
	case 'splithttp': {
		const o = proxy['xhttp-opts'] || proxy['splithttp-opts'] || {};
		config.transport = 'xhttp';
		config.xhttp_host = o.host || host_header(o.headers);
		config.xhttp_path = o.path;
		config.xhttp_mode = o.mode;
		apply_xhttp_extra(config, xhttp_extra_from(o), {});
		break;
	}
	default:
		return false;
	}

	return true;
};

function clash_plugin(config, proxy) {
	const o = proxy['plugin-opts'] || {};

	if (proxy.plugin === 'obfs' || proxy.plugin === 'obfs-local' || proxy.plugin === 'simple-obfs') {
		config.shadowsocks_plugin = 'obfs-local';
		config.shadowsocks_plugin_opts = `obfs=${o.mode || 'http'}` + (o.host ? `;obfs-host=${o.host}` : '');
	} else if (proxy.plugin === 'v2ray-plugin') {
		config.shadowsocks_plugin = 'v2ray-plugin';
		config.shadowsocks_plugin_opts = `mode=${o.mode || 'websocket'}` + (o.tls === true ? ';tls' : '') +
			(o.host ? `;host=${o.host}` : '') + (o.path ? `;path=${o.path}` : '');
	} else if (proxy.plugin)
		return false;

	return true;
};

function parse_clash(p) {
	const types = { ss: 'shadowsocks', socks5: 'socks', hy2: 'hysteria2' };
	let config = {
		label: str(p.name),
		type: types[p.type] || p.type,
		address: str(p.server),
		port: str(p.port),
		tcp_fast_open: flag(p.tfo),
		tcp_multi_path: flag(p.mptcp)
	};
	let tls = (p.tls === true);

	switch (config.type) {
	case 'anytls':
		tls = true;
		config.password = str(p.password);
		break;
	case 'http':
		config.username = str(p.username);
		config.password = str(p.password);
		break;
	case 'socks':
		config.socks_version = '5';
		config.username = str(p.username);
		config.password = str(p.password);
		break;
	case 'shadowsocks':
		config.shadowsocks_encrypt_method = p.cipher;
		config.password = str(p.password);
		config.udp_over_tcp = flag(p['udp-over-tcp']);
		config.udp_over_tcp_version = str(p['udp-over-tcp-version']);
		if (!clash_plugin(config, p))
			return null;
		break;
	case 'trojan':
		tls = true;
		config.password = str(p.password);
		break;
	case 'vmess':
		config.uuid = p.uuid;
		config.vmess_alterid = str(p.alterId);
		config.vmess_encrypt = p.cipher || 'auto';
		break;
	case 'vless':
		tls = tls || !!p['reality-opts'];
		config.uuid = p.uuid;
		config.vless_flow = p.flow;
		config.vless_encryption = (p.encryption === 'none') ? null : p.encryption;
		break;
	case 'hysteria':
		tls = true;
		config.hysteria_auth_type = (p['auth-str'] || p.auth_str) ? 'string' : (p.auth ? 'base64' : null);
		config.hysteria_auth_payload = p['auth-str'] || p.auth_str || p.auth;
		config.hysteria_obfs_password = p.obfs;
		config.hysteria_up_mbps = number(p.up);
		config.hysteria_down_mbps = number(p.down);
		config.hysteria_hopping_port = p.ports ? map(list(p.ports), (v) => replace(v, '-', ':')) : null;
		break;
	case 'hysteria2':
		tls = true;
		config.password = str(p.password);
		config.hysteria_obfs_type = p.obfs;
		config.hysteria_obfs_password = str(p['obfs-password']);
		config.hysteria_up_mbps = number(p.up);
		config.hysteria_down_mbps = number(p.down);
		config.hysteria_hopping_port = p.ports ? map(list(p.ports), (v) => {
			v = replace(v, '-', ':');
			return match(v, /:/) ? v : `${v}:${v}`;
		}) : null;
		break;
	case 'tuic':
		tls = true;
		config.uuid = p.uuid;
		config.password = str(p.password);
		config.tuic_congestion_control = p['congestion-controller'];
		config.tuic_udp_relay_mode = p['udp-relay-mode'];
		config.tuic_udp_over_stream = flag(p['udp-over-stream']);
		config.tuic_enable_zero_rtt = flag(p['reduce-rtt']);
		/* mihomo counts in milliseconds */
		config.tuic_heartbeat = p['heartbeat-interval'] ? str(int(p['heartbeat-interval'] / 1000)) : null;
		break;
	default:
		return null;
	}

	if (tls) {
		config.tls = '1';
		config.tls_sni = p.servername || p.sni;
		config.tls_alpn = list(p.alpn);
		config.tls_insecure = flag(p['skip-cert-verify']) || '0';
		config.tls_utls = p['client-fingerprint'];
		if (p['reality-opts']) {
			config.tls_reality = '1';
			config.tls_reality_public_key = str(p['reality-opts']['public-key']);
			config.tls_reality_short_id = str(p['reality-opts']['short-id']);
		}
	} else
		config.tls = '0';

	if (config.type in ['vless', 'vmess', 'trojan'] && !apply_clash_transport(config, p))
		return null;

	return config;
};

function parse_singbox(o) {
	const types = ['anytls', 'http', 'hysteria', 'hysteria2', 'shadowsocks', 'socks', 'trojan', 'tuic', 'vless', 'vmess'];
	/* Chained outbounds need their detour, which a node cannot express */
	if (!(o.type in types) || o.detour)
		return null;

	let config = {
		label: str(o.tag),
		type: o.type,
		address: str(o.server),
		port: str(o.server_port),
		username: str(o.username),
		password: str(o.password),
		uuid: o.uuid,
		tcp_fast_open: flag(o.tcp_fast_open),
		tcp_multi_path: flag(o.tcp_multi_path),
		udp_fragment: flag(o.udp_fragment)
	};

	switch (o.type) {
	case 'shadowsocks':
		config.shadowsocks_encrypt_method = o.method;
		config.shadowsocks_plugin = o.plugin;
		config.shadowsocks_plugin_opts = o.plugin_opts;
		config.udp_over_tcp = flag((type(o.udp_over_tcp) === 'object') ? o.udp_over_tcp.enabled : o.udp_over_tcp);
		config.udp_over_tcp_version = str(o.udp_over_tcp?.version);
		break;
	case 'socks':
		config.socks_version = o.version || '5';
		break;
	case 'vmess':
		config.vmess_alterid = str(o.alter_id);
		config.vmess_encrypt = o.security || 'auto';
		break;
	case 'vless':
		config.vless_flow = o.flow;
		config.vless_encryption = o.encryption;
		break;
	case 'hysteria':
	case 'hysteria2':
		config.hysteria_up_mbps = str(o.up_mbps);
		config.hysteria_down_mbps = str(o.down_mbps);
		config.hysteria_hopping_port = list(o.server_ports);
		if (o.type === 'hysteria') {
			config.hysteria_auth_type = o.auth_str ? 'string' : (o.auth ? 'base64' : null);
			config.hysteria_auth_payload = o.auth_str || o.auth;
			config.hysteria_obfs_password = o.obfs;
		} else {
			config.hysteria_obfs_type = o.obfs?.type;
			config.hysteria_obfs_password = o.obfs?.password;
		}
		break;
	case 'tuic':
		config.tuic_congestion_control = o.congestion_control;
		config.tuic_udp_relay_mode = o.udp_relay_mode;
		config.tuic_udp_over_stream = flag(o.udp_over_stream);
		config.tuic_enable_zero_rtt = flag(o.zero_rtt_handshake);
		config.tuic_heartbeat = number(o.heartbeat);
		break;
	}

	const tls = o.tls;
	if (tls && tls.enabled !== false) {
		config.tls = '1';
		config.tls_sni = tls.server_name;
		config.tls_alpn = list(tls.alpn);
		config.tls_insecure = flag(tls.insecure) || '0';
		config.tls_utls = (tls.utls?.enabled === false) ? null : tls.utls?.fingerprint;
		if (tls.reality && tls.reality.enabled !== false) {
			config.tls_reality = '1';
			config.tls_reality_public_key = tls.reality.public_key;
			config.tls_reality_short_id = str(tls.reality.short_id);
		}
	} else
		config.tls = '0';

	const t = o.transport;
	if (t?.type) {
		config.transport = t.type;
		switch (t.type) {
		case 'ws':
			config.ws_path = t.path;
			config.ws_host = host_header(t.headers);
			config.websocket_early_data = str(t.max_early_data);
			config.websocket_early_data_header = t.early_data_header_name;
			apply_ws_early_data(config);
			break;
		case 'grpc':
			config.grpc_servicename = t.service_name;
			break;
		case 'http':
			config.http_path = first(t.path);
			config.http_host = list(t.host);
			config.http_method = t.method;
			break;
		case 'httpupgrade':
			config.httpupgrade_host = t.host || host_header(t.headers);
			config.http_path = t.path;
			break;
		case 'xhttp':
			config.xhttp_host = t.host;
			config.xhttp_path = t.path;
			config.xhttp_mode = t.mode;
			apply_xhttp_extra(config, xhttp_extra_from(t), {});
			break;
		default:
			return null;
		}
	}

	return config;
};

/* Turn a Clash or sing-box entry into node options, null if unsupported */
export function parse_object_node(node, features) {
	const config = (node.nodetype === 'mihomo') ? parse_clash(node) : parse_singbox(node);
	if (!config)
		return null;

	if (config.type in ['hysteria', 'hysteria2', 'tuic'] && !features.with_quic)
		return null;
	if (!features.with_utls)
		config.tls_utls = null;

	/* A node like this would keep the core from starting */
	if ((config.type in ['vless', 'vmess', 'tuic'] && !config.uuid) ||
	    (config.type in ['trojan', 'hysteria2', 'anytls', 'shadowsocks'] && !config.password) ||
	    (config.tls_reality === '1' && !config.tls_reality_public_key))
		return null;

	return config;
};

/* Minimal YAML reader for the "proxies" list of Clash */
function split_flow(s) {
	let items = [], cur = '', quote = null, depth = 0;
	for (let i = 0; i < length(s); i++) {
		const c = substr(s, i, 1);
		if (quote) {
			if (c === quote)
				quote = null;
		} else if (c === '"' || c === "'")
			quote = c;
		else if (c === '{' || c === '[')
			depth++;
		else if (c === '}' || c === ']')
			depth--;
		else if (c === ',' && depth === 0) {
			push(items, trim(cur));
			cur = '';
			continue;
		}
		cur += c;
	}
	if (trim(cur) !== '')
		push(items, trim(cur));
	return items;
};

function split_pair(s) {
	const m = match(s, /^("[^"]*"|'[^']*'|[^:{}"']+):([[:space:]]+(.*))?$/) ||
	          match(s, /^("[^"]*"|'[^']*'):[[:space:]]*((.*))$/);
	if (!m)
		return null;

	let key = trim(m[1]);
	if (match(key, /^["']/))
		key = substr(key, 1, length(key) - 2);

	return { key: key, value: trim(m[3] ?? '') };
};

function scalar(v) {
	v = trim(v);

	let m = match(v, /^"(([^"\\]|\\.)*)"/);
	if (m) {
		try {
			return json(`"${m[1]}"`);
		} catch(e) {
			return m[1];
		}
	}
	m = match(v, /^'(([^']|'')*)'/);
	if (m)
		return replace(m[1], /''/g, "'");

	if (substr(v, 0, 1) !== '{' && substr(v, 0, 1) !== '[')
		v = trim(replace(v, /[[:space:]]#.*$/, ''));

	if (v === '' || v === 'null' || v === '~')
		return null;
	if (v === 'true')
		return true;
	if (v === 'false')
		return false;

	return v;
};

function flow_value(v) {
	v = trim(v);
	const open = substr(v, 0, 1), inner = substr(v, 1, length(v) - 2);

	if (open === '[')
		return map(split_flow(inner), (i) => flow_value(i));

	if (open === '{') {
		let obj = {};
		for (let part in split_flow(inner)) {
			const kv = split_pair(part);
			if (kv)
				obj[kv.key] = flow_value(kv.value);
		}
		return obj;
	}

	return scalar(v);
};

/* Parse the block starting at lines[pos.i], all sharing the same indent */
function yaml_block(lines, pos) {
	const indent = lines[pos.i].indent;
	const is_list = !!match(lines[pos.i].text, /^-([[:space:]]|$)/);
	let result = is_list ? [] : {};

	while (pos.i < length(lines)) {
		const line = lines[pos.i];
		if (line.indent !== indent || !!match(line.text, /^-([[:space:]]|$)/) !== is_list)
			break;

		if (is_list) {
			const rest = trim(substr(line.text, 1));
			if (rest === '') {
				pos.i++;
				push(result, (pos.i < length(lines) && lines[pos.i].indent > indent) ?
					yaml_block(lines, pos) : null);
			} else if (substr(rest, 0, 1) !== '{' && split_pair(rest)) {
				/* "- key: value" opens a map indented past the dash */
				lines[pos.i] = { indent: indent + length(line.text) - length(rest), text: rest };
				push(result, yaml_block(lines, pos));
			} else {
				push(result, flow_value(rest));
				pos.i++;
			}
			continue;
		}

		const kv = split_pair(line.text);
		pos.i++;
		if (!kv)
			continue;

		if (kv.value !== '') {
			result[kv.key] = flow_value(kv.value);
			continue;
		}

		const next = lines[pos.i];
		if (next && (next.indent > indent ||
		    (next.indent === indent && match(next.text, /^-([[:space:]]|$)/))))
			result[kv.key] = yaml_block(lines, pos);
		else
			result[kv.key] = null;
	}

	return result;
};

export function parse_clash_yaml(text) {
	let lines = [], found = false;

	for (let raw in split(text, '\n')) {
		raw = replace(raw, /\r$/, '');
		const body = trim(raw);

		if (!found) {
			found = !!match(raw, /^proxies:[[:space:]]*(#.*)?$/);
			continue;
		}
		if (body === '' || substr(body, 0, 1) === '#')
			continue;

		const indent = length(raw) - length(replace(raw, /^[[:space:]]+/, ''));
		if (indent === 0 && substr(body, 0, 1) !== '-')
			break;

		push(lines, { indent: indent, text: body });
	}

	if (!length(lines))
		return [];

	return yaml_block(lines, { i: 0 });
};

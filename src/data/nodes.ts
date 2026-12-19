import type {
  AppRuleState,
  CoreEngine,
  CustomRule,
  ProtocolType,
  ProxyNode,
  ProxySettings,
  ServiceApp,
  SubscriptionSource,
} from '../types/proxy';

export const DEFAULT_SUBSCRIPTIONS: SubscriptionSource[] = [
  {
    id: 'sub-eu-gaming',
    name: 'EU Low-Ping Gaming Pack',
    url: 'https://sub.px2proxy.net/api/v1/client/subscribe?token=demo-eu-pack',
    userAgent: 'sing-box',
    updateIntervalHours: 12,
    lastUpdated: 'Today, 20:15',
    nodeCount: 3,
    usedGb: 42.6,
    totalGb: 250,
  },
];

export const DEFAULT_NODES: ProxyNode[] = [
  {
    id: 'fra-hy2',
    name: 'Frankfurt Game-01',
    country: 'Germany',
    city: 'Frankfurt',
    region: 'Europe',
    protocol: 'Hysteria 2',
    core: 'sing-box',
    host: 'de-fra1.px2proxy.net',
    port: 443,
    latencyMs: 38,
    lossPercent: 0.0,
    loadPercent: 24,
    gamingReady: true,
    source: 'subscription',
    subscriptionId: 'sub-eu-gaming',
  },
  {
    id: 'ams-vless',
    name: 'Amsterdam Reality',
    country: 'Netherlands',
    city: 'Amsterdam',
    region: 'Europe',
    protocol: 'VLESS',
    core: 'xray',
    host: 'nl-ams2.px2proxy.net',
    port: 443,
    latencyMs: 44,
    lossPercent: 0.0,
    loadPercent: 31,
    gamingReady: true,
    source: 'subscription',
    subscriptionId: 'sub-eu-gaming',
  },
  {
    id: 'ist-hy2',
    name: 'Istanbul Bridge',
    country: 'Turkey',
    city: 'Istanbul',
    region: 'Middle East',
    protocol: 'Hysteria 2',
    core: 'sing-box',
    host: 'tr-ist1.px2proxy.net',
    port: 8443,
    latencyMs: 26,
    lossPercent: 0.1,
    loadPercent: 42,
    gamingReady: true,
    source: 'preset',
  },
  {
    id: 'dxb-wg',
    name: 'Dubai Direct UDP',
    country: 'UAE',
    city: 'Dubai',
    region: 'Middle East',
    protocol: 'WireGuard',
    core: 'wireguard',
    host: 'ae-dxb1.px2proxy.net',
    port: 51820,
    latencyMs: 34,
    lossPercent: 0.0,
    loadPercent: 19,
    gamingReady: true,
    source: 'manual',
  },
  {
    id: 'hel-ovpn',
    name: 'Helsinki OpenVPN',
    country: 'Finland',
    city: 'Helsinki',
    region: 'Europe',
    protocol: 'OpenVPN',
    core: 'openvpn',
    host: 'fi-hel1.px2proxy.net',
    port: 1194,
    latencyMs: 52,
    lossPercent: 0.0,
    loadPercent: 18,
    gamingReady: false,
    source: 'file',
  },
  {
    id: 'sgp-hy2',
    name: 'Singapore APAC',
    country: 'Singapore',
    city: 'Singapore',
    region: 'Asia',
    protocol: 'Hysteria 2',
    core: 'hysteria2',
    host: 'sg-sin1.px2proxy.net',
    port: 443,
    latencyMs: 89,
    lossPercent: 0.2,
    loadPercent: 36,
    gamingReady: true,
    source: 'subscription',
    subscriptionId: 'sub-eu-gaming',
  },
  {
    id: 'nyc-l2tp',
    name: 'New York L2TP/IPsec',
    country: 'United States',
    city: 'New York',
    region: 'North America',
    protocol: 'L2TP/IPsec',
    core: 'xray',
    host: 'us-nyc1.px2proxy.net',
    port: 1701,
    latencyMs: 118,
    lossPercent: 0.1,
    loadPercent: 28,
    gamingReady: false,
    source: 'manual',
  },
];

export function protocolToCore(protocol: ProtocolType): CoreEngine {
  switch (protocol) {
    case 'VLESS':
    case 'VMess':
    case 'Trojan':
    case 'L2TP/IPsec':
      return 'xray';
    case 'WireGuard':
      return 'wireguard';
    case 'OpenVPN':
      return 'openvpn';
    case 'Hysteria 2':
    case 'Shadowsocks':
    case 'SOCKS5':
    case 'HTTP':
    default:
      return 'sing-box';
  }
}

export function parseProxyUri(raw: string, subscriptionId?: string): ProxyNode | null {
  const trimmed = raw.trim();
  const schemeMatch = trimmed.match(
    /^(vless|vmess|hysteria2|hy2|hysteria|trojan|ss|socks5|http|wg|ovpn):\/\//i,
  );
  if (!schemeMatch) return null;

  const scheme = schemeMatch[1].toLowerCase();
  const protocolMap: Record<string, ProtocolType> = {
    vless: 'VLESS',
    vmess: 'VMess',
    hysteria2: 'Hysteria 2',
    hy2: 'Hysteria 2',
    hysteria: 'Hysteria 2',
    trojan: 'Trojan',
    ss: 'Shadowsocks',
    socks5: 'SOCKS5',
    http: 'HTTP',
    wg: 'WireGuard',
    ovpn: 'OpenVPN',
  };

  const protocol = protocolMap[scheme];
  let host = 'custom.node.local';
  let port = 443;
  let label = `Imported ${protocol}`;

  // Attempt base64 VMess decode
  if (scheme === 'vmess') {
    const b64 = trimmed.slice('vmess://'.length).split('#')[0];
    try {
      const jsonStr = atob(b64);
      const parsed = JSON.parse(jsonStr) as { add?: string; port?: number | string; ps?: string };
      if (parsed.add) host = parsed.add;
      if (parsed.port) port = Number(parsed.port) || 443;
      if (parsed.ps) label = parsed.ps;
    } catch {
      // Fallback to URL parser below
    }
  }

  try {
    const normalized = trimmed.replace(
      /^(vless|vmess|hysteria2|hy2|hysteria|trojan|ss|socks5|http|wg|ovpn):\/\//i,
      'https://',
    );
    const url = new URL(normalized);
    if (host === 'custom.node.local' && url.hostname) host = url.hostname;
    if (port === 443 && url.port) port = Number(url.port) || 443;
    if (url.hash && url.hash.length > 1) {
      label = decodeURIComponent(url.hash.slice(1)).replace(/[_-]+/g, ' ');
    }
  } catch {
    const hashIdx = trimmed.indexOf('#');
    if (hashIdx > -1 && hashIdx + 1 < trimmed.length) {
      label = decodeURIComponent(trimmed.slice(hashIdx + 1)).replace(/[_-]+/g, ' ');
    }
  }

  return {
    id: `node-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    name: label.slice(0, 34),
    country: 'Imported',
    city: host.slice(0, 22),
    region: 'Europe',
    protocol,
    core: protocolToCore(protocol),
    host,
    port,
    latencyMs: 36 + Math.round(Math.random() * 24),
    lossPercent: 0.0,
    loadPercent: 18,
    gamingReady: protocol === 'Hysteria 2' || protocol === 'WireGuard',
    source: subscriptionId ? 'subscription' : 'uri',
    subscriptionId,
    uri: trimmed,
    isCustom: true,
  };
}

export function parseBulkUris(rawText: string, subscriptionId?: string): ProxyNode[] {
  let content = rawText.trim();
  if (!content) return [];

  // Try base64 decode if no scheme is visible directly
  if (!/^[a-z0-9+.-]+:\/\//im.test(content)) {
    try {
      const decoded = atob(content.replace(/\s+/g, ''));
      if (/:\/\//.test(decoded)) {
        content = decoded;
      }
    } catch {
      // Not base64, continue line scan
    }
  }

  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const nodes: ProxyNode[] = [];
  for (const line of lines) {
    const parsed = parseProxyUri(line, subscriptionId);
    if (parsed) nodes.push(parsed);
  }
  return nodes;
}

export function parseRawOrFileConfig(
  nameHint: string,
  rawContent: string,
): { nodes: ProxyNode[]; detectedFormat: string } {
  const text = rawContent.trim();
  const cleanName = nameHint.replace(/\.(json|ovpn|conf|yaml|yml|txt)$/i, '').trim() || 'Imported Config';

  // 1. Check JSON (sing-box / Xray-core)
  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      const data = JSON.parse(text) as {
        outbounds?: Array<{
          type?: string;
          protocol?: string;
          tag?: string;
          server?: string;
          server_port?: number;
          settings?: { vnext?: Array<{ address?: string; port?: number }>; servers?: Array<{ address?: string; port?: number }> };
        }>;
      };
      const outbounds = Array.isArray(data.outbounds) ? data.outbounds : [];
      const extracted: ProxyNode[] = [];
      for (const ob of outbounds) {
        const rawType = (ob.type || ob.protocol || '').toLowerCase();
        if (['direct', 'block', 'dns', 'selector', 'urltest', 'freedom', 'blackhole'].includes(rawType)) {
          continue;
        }
        const host =
          ob.server ||
          ob.settings?.vnext?.[0]?.address ||
          ob.settings?.servers?.[0]?.address ||
          'json-node.local';
        const port =
          Number(ob.server_port) ||
          Number(ob.settings?.vnext?.[0]?.port) ||
          Number(ob.settings?.servers?.[0]?.port) ||
          443;

        const protocol: ProtocolType =
          rawType.includes('hysteria') || rawType === 'hy2'
            ? 'Hysteria 2'
            : rawType.includes('vless')
              ? 'VLESS'
              : rawType.includes('vmess')
                ? 'VMess'
                : rawType.includes('trojan')
                  ? 'Trojan'
                  : rawType.includes('wireguard')
                    ? 'WireGuard'
                    : rawType.includes('shadowsocks')
                      ? 'Shadowsocks'
                      : rawType.includes('socks')
                        ? 'SOCKS5'
                        : 'VLESS';

        extracted.push({
          id: `json-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          name: (ob.tag && ob.tag !== 'proxy' ? ob.tag : `${cleanName} (${protocol})`).slice(0, 34),
          country: 'JSON',
          city: host.slice(0, 22),
          region: 'Europe',
          protocol,
          core: protocolToCore(protocol),
          host,
          port,
          latencyMs: 39,
          lossPercent: 0.0,
          loadPercent: 16,
          gamingReady: protocol === 'Hysteria 2' || protocol === 'WireGuard',
          source: 'file',
          rawConfig: text,
          isCustom: true,
        });
      }
      if (extracted.length > 0) {
        return { nodes: extracted, detectedFormat: 'sing-box / Xray JSON' };
      }
    } catch {
      // fall through to other detectors
    }
  }

  // 2. Check WireGuard .conf
  if (/\[Interface\]/i.test(text) && /\[Peer\]/i.test(text)) {
    const endpointMatch = text.match(/Endpoint\s*=\s*([^\s:]+):(\d+)/i);
    const pubKeyMatch = text.match(/PublicKey\s*=\s*([^\s]+)/i);
    const mtuMatch = text.match(/MTU\s*=\s*(\d+)/i);
    const addrMatch = text.match(/Address\s*=\s*([^\s,]+)/i);
    const host = endpointMatch?.[1] || 'wg.endpoint.local';
    const port = Number(endpointMatch?.[2]) || 51820;

    return {
      detectedFormat: 'WireGuard (.conf)',
      nodes: [
        {
          id: `wg-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          name: cleanName.slice(0, 34),
          country: 'WireGuard',
          city: host.slice(0, 22),
          region: 'Europe',
          protocol: 'WireGuard',
          core: 'wireguard',
          host,
          port,
          latencyMs: 33,
          lossPercent: 0.0,
          loadPercent: 14,
          gamingReady: true,
          source: 'file',
          rawConfig: text,
          manualFields: {
            peerPublicKey: pubKeyMatch?.[1],
            localAddress: addrMatch?.[1],
            mtu: mtuMatch ? Number(mtuMatch[1]) : 1420,
          },
          isCustom: true,
        },
      ],
    };
  }

  // 3. Check OpenVPN .ovpn
  if (/\bremote\s+[^\s]+/i.test(text) && (/\bclient\b/i.test(text) || /<ca>/i.test(text) || /\bdev\s+tun\b/i.test(text))) {
    const remoteMatch = text.match(/\bremote\s+([^\s]+)(?:\s+(\d+))?/i);
    const protoMatch = text.match(/\bproto\s+(udp|tcp)/i);
    const host = remoteMatch?.[1] || 'ovpn.endpoint.local';
    const port = Number(remoteMatch?.[2]) || 1194;
    return {
      detectedFormat: `OpenVPN (.ovpn · ${(protoMatch?.[1] || 'udp').toUpperCase()})`,
      nodes: [
        {
          id: `ovpn-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          name: cleanName.slice(0, 34),
          country: 'OpenVPN',
          city: host.slice(0, 22),
          region: 'Europe',
          protocol: 'OpenVPN',
          core: 'openvpn',
          host,
          port,
          latencyMs: 49,
          lossPercent: 0.0,
          loadPercent: 18,
          gamingReady: (protoMatch?.[1] || 'udp').toLowerCase() === 'udp',
          source: 'file',
          rawConfig: text,
          manualFields: {
            transport: (protoMatch?.[1] || 'udp').toLowerCase() === 'tcp' ? 'tcp' : 'udp',
          },
          isCustom: true,
        },
      ],
    };
  }

  // 4. Fallback to bulk URI / base64
  const uriNodes = parseBulkUris(text);
  if (uriNodes.length > 0) {
    return {
      nodes: uriNodes.map((n) => ({ ...n, source: 'file' })),
      detectedFormat: `URI List (${uriNodes.length} nodes)`,
    };
  }

  return { nodes: [], detectedFormat: 'Unknown format' };
}

export function buildCoreConfigJson(
  settings: ProxySettings,
  activeNode: ProxyNode,
  services: ServiceApp[],
  appRules: Record<string, AppRuleState>,
  customRules: CustomRule[],
): string {
  const proxyApps = services.filter((s) => appRules[s.id]?.action === 'proxy');
  const blockedApps = services.filter((s) => appRules[s.id]?.action === 'block');

  const proxyProcesses = Array.from(
    new Set(proxyApps.flatMap((s) => s.executables).filter(Boolean)),
  );
  const proxyDomains = Array.from(
    new Set(proxyApps.flatMap((s) => s.domains).filter(Boolean)),
  );
  const blockedDomains = Array.from(
    new Set(blockedApps.flatMap((s) => s.domains).filter(Boolean)),
  );

  const outboundAction = (listType: CustomRule['listType']) =>
    listType === 'include' ? 'px2proxy-out' : listType === 'block' ? 'block' : 'direct';

  if (settings.coreEngine === 'xray') {
    return JSON.stringify(
      {
        log: { loglevel: 'warning' },
        inbounds: [
          {
            tag: 'px2proxy-mixed-in',
            listen: settings.localHost,
            port: settings.localPort,
            protocol: 'mixed',
            settings: { udp: settings.udpQuicForward },
          },
        ],
        outbounds: [
          {
            tag: 'px2proxy-out',
            protocol: activeNode.protocol.toLowerCase().replace(/[^a-z0-9]/g, ''),
            settings: { vnext: [{ address: activeNode.host, port: activeNode.port }] },
          },
          { tag: 'direct', protocol: 'freedom' },
          { tag: 'block', protocol: 'blackhole' },
        ],
        routing: {
          domainStrategy: settings.dnsMode === 'remote-dns' ? 'IPIfNonMatch' : 'AsIs',
          rules: [
            ...(settings.lanBypass
              ? [{ type: 'field', ip: ['geoip:private'], outboundTag: 'direct' }]
              : []),
            ...customRules.map((r) => ({
              type: 'field',
              ...(r.type === 'cidr' ? { ip: [r.pattern] } : { domain: [r.pattern] }),
              outboundTag: outboundAction(r.listType),
            })),
            ...(proxyDomains.length
              ? [{ type: 'field', domain: proxyDomains.slice(0, 60), outboundTag: 'px2proxy-out' }]
              : []),
            ...(blockedDomains.length
              ? [{ type: 'field', domain: blockedDomains, outboundTag: 'block' }]
              : []),
          ],
        },
      },
      null,
      2,
    );
  }

  return JSON.stringify(
    {
      dns: {
        strategy: settings.ipv6Protection ? 'ipv4_only' : 'prefer_ipv4',
        servers: [
          {
            tag: 'remote-dns',
            address: settings.remoteDns,
            detour: settings.dnsMode === 'direct-dns' ? 'direct' : 'px2proxy-out',
          },
          { tag: 'local-dns', address: 'local', detour: 'direct' },
        ],
      },
      inbounds: [
        {
          type: 'mixed',
          tag: 'px2proxy-mixed-in',
          listen: settings.localHost,
          listen_port: settings.localPort,
        },
        ...(settings.tunMode !== 'system-proxy'
          ? [
              {
                type: 'tun',
                tag: 'px2proxy-wintun',
                interface_name: 'px2proxy-tun0',
                inet4_address: settings.tunAddress,
                mtu: settings.tunMtu,
                auto_route: settings.routingMode === 'full',
                strict_route: settings.killSwitch || settings.ipv6Protection,
              },
            ]
          : []),
      ],
      outbounds: [
        {
          type:
            activeNode.protocol === 'Hysteria 2'
              ? 'hysteria2'
              : activeNode.protocol.toLowerCase().replace(/[^a-z0-9]/g, ''),
          tag: 'px2proxy-out',
          server: activeNode.host,
          server_port: activeNode.port,
        },
        { type: 'direct', tag: 'direct' },
        { type: 'block', tag: 'block' },
      ],
      route: {
        final: settings.routingMode === 'full' ? 'px2proxy-out' : 'direct',
        rules: [
          ...(settings.lanBypass ? [{ ip_is_private: true, outbound: 'direct' }] : []),
          ...(proxyProcesses.length
            ? [{ process_name: proxyProcesses, outbound: 'px2proxy-out' }]
            : []),
          ...(proxyDomains.length
            ? [{ domain_suffix: proxyDomains.slice(0, 60), outbound: 'px2proxy-out' }]
            : []),
          ...customRules.map((r) => ({
            ...(r.type === 'process'
              ? { process_name: [r.pattern] }
              : r.type === 'cidr'
                ? { ip_cidr: [r.pattern] }
                : { domain_suffix: [r.pattern] }),
            outbound: outboundAction(r.listType),
          })),
        ],
      },
    },
    null,
    2,
  );
}

export function sanitizeLogMessage(msg: string): string {
  return msg
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '[REDACTED-UUID]')
    .replace(/(password|token|secret|key)=([^&\s]+)/gi, '$1=[REDACTED]')
    .replace(/([a-z0-9+.-]+:\/\/)([^@\s]+@)/gi, '$1[REDACTED]@');
}

import { execFile } from "node:child_process";
import https from "node:https";
import { lookup } from "node:dns/promises";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir, networkInterfaces } from "node:os";
import { basename, dirname, join } from "node:path";
import { promisify } from "node:util";
import { REGION_NAMES, RESTRICTED_REGIONS } from "../core/domains.js";
import { isHostTunHijackingDefaultRoute } from "../core/engine.js";
import {
  hashIpForComparison,
  isFakeIpv4,
  isGlobalUnicastIpv6,
  maskIp,
  parseClashYamlMetadataSafely,
  sanitizePath,
} from "../core/privacy.js";
import { inspectClaudeSettingsAndProxyEnv } from "../core/settings-env-inspector.js";
import type {
  ClaudeBinaryItem,
  DomainProbeResult,
  DomainTarget,
  FirewallAudit,
  ProxyStaticAudit,
  PublicExitSnapshot,
} from "../types/report.js";
import { classifyAsnOrg } from "./darwin.js";
import type {
  AuditOptions,
  EnvironmentHygieneSnapshot,
  KillSwitchProbeSnapshot,
  NetworkStackSnapshot,
  PlatformAdapter,
} from "./types.js";
import {
  type AuthenticodeRecord,
  classifyWindowsNetworkAdapters,
  evaluateWindowsFirewallCoverage,
  extractListeningLoopbackPortsWin,
  inspectWindowsCliBinaryKind,
  mapWindowsProgIdToBrowser,
  normalizeWindowsTimezone,
  parseRoutePrintIpv4,
  parseWinInetAndWinHttpProxy,
  parseWslConfigMode,
  resolveWindowsRouteForIpv4,
  verifyAnthropicAuthenticode,
  type WinAdapterEntry,
  type WinFirewallProfileEntry,
  type WinFirewallRuleEntry,
  type WinRouteEntry,
} from "./win32-parser.js";

const execFileAsync = promisify(execFile);

interface WinProcessInfo {
  name: string;
  path?: string;
}

interface WinSystemRawSnapshot {
  adapters: WinAdapterEntry[];
  routes: WinRouteEntry[];
  dnsByInterface: { interfaceIndex: number; interfaceAlias: string; servers: string[] }[];
  winInet: {
    proxyEnable?: number | boolean;
    proxyServer?: string;
    autoConfigUrl?: string;
  };
  defaultBrowserProgId?: string;
  windowsTimezoneId?: string;
  cultureName?: string;
  regEnv: Record<string, string>;
  processes: WinProcessInfo[];
  firewallProfiles: WinFirewallProfileEntry[];
  firewallBlockRules: WinFirewallRuleEntry[];
  hasClaudeStartupEntry: boolean;
  wslInstalled: boolean;
}

const EMPTY_RAW_SNAPSHOT: WinSystemRawSnapshot = {
  adapters: [],
  routes: [],
  dnsByInterface: [],
  winInet: {},
  regEnv: {},
  processes: [],
  firewallProfiles: [],
  firewallBlockRules: [],
  hasClaudeStartupEntry: false,
  wslInstalled: false,
};

async function runWinCmd(cmd: string, args: string[], timeoutMs = 2800): Promise<string> {
  try {
    const { stdout } = await execFileAsync(cmd, args, {
      timeout: timeoutMs,
      maxBuffer: 6 * 1024 * 1024,
      windowsHide: true,
    });
    return stdout || "";
  } catch {
    return "";
  }
}

async function runPowerShellJson<T>(psScript: string, timeoutMs = 5500): Promise<T | null> {
  const fullScript = [
    "$ErrorActionPreference = 'SilentlyContinue'",
    "$ProgressPreference = 'SilentlyContinue'",
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)",
    psScript,
  ].join("\n");

  const encoded = Buffer.from(fullScript, "utf16le").toString("base64");
  const sysRoot = process.env.SystemRoot || "C:\\Windows";
  const psCandidates = [
    join(sysRoot, "System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
    "powershell.exe",
  ];
  const psBin = psCandidates.find((p) => p === "powershell.exe" || existsSync(p)) || "powershell.exe";

  const out = await runWinCmd(
    psBin,
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
    timeoutMs
  );
  const trimmed = out.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed) as T;
  } catch {
    // 截取首个 JSON 对象或数组防止前导噪声
    const objStart = trimmed.indexOf("{");
    const objEnd = trimmed.lastIndexOf("}");
    if (objStart >= 0 && objEnd > objStart) {
      try {
        return JSON.parse(trimmed.slice(objStart, objEnd + 1)) as T;
      } catch {
        return null;
      }
    }
    return null;
  }
}

function parseCdnCgiTrace(body: string): { ip?: string; loc?: string; colo?: string } {
  const map: Record<string, string> = {};
  for (const line of body.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return { ip: map.ip, loc: map.loc?.toUpperCase(), colo: map.colo };
}

function getRegionName(code: string): { zh: string; en: string } {
  const upper = (code || "UNKNOWN").toUpperCase();
  return REGION_NAMES[upper] || { zh: upper, en: upper };
}

function httpsGetTextFallback(
  url: string,
  family: 4 | 6 = 4,
  timeoutMs = 3200
): Promise<{ ok: boolean; body: string; latencyMs: number }> {
  const start = Date.now();
  return new Promise((resolve) => {
    const req = https.get(url, { family, timeout: timeoutMs, agent: false }, (res) => {
      let data = "";
      res.on("data", (chunk) => {
        if (data.length < 128 * 1024) data += String(chunk);
      });
      res.on("end", () => {
        resolve({ ok: (res.statusCode || 500) < 400, body: data, latencyMs: Date.now() - start });
      });
    });
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, body: "", latencyMs: Date.now() - start });
    });
    req.on("error", () => {
      resolve({ ok: false, body: "", latencyMs: Date.now() - start });
    });
  });
}

function resolveWindowsCurlPath(): string | null {
  const sysRoot = process.env.SystemRoot || "C:\\Windows";
  const sysCurl = join(sysRoot, "System32\\curl.exe");
  if (existsSync(sysCurl)) return sysCurl;
  return null;
}

async function runWinCurlProbe(
  args: string[],
  timeoutSec = 3.2,
  fallbackUrl?: string,
  fallbackFamily: 4 | 6 = 4
): Promise<{ ok: boolean; body: string; latencyMs: number }> {
  const curlBin = resolveWindowsCurlPath();
  if (curlBin) {
    const start = Date.now();
    try {
      const { stdout } = await execFileAsync(
        curlBin,
        ["-sS", "--max-time", String(timeoutSec), ...args],
        {
          timeout: Math.ceil((timeoutSec + 1.0) * 1000),
          maxBuffer: 512 * 1024,
          windowsHide: true,
          env: {
            SystemRoot: process.env.SystemRoot || "C:\\Windows",
            USERPROFILE: homedir(),
            PATH: `${join(process.env.SystemRoot || "C:\\Windows", "System32")}`,
          },
        }
      );
      if (stdout && stdout.trim()) {
        return { ok: true, body: stdout, latencyMs: Date.now() - start };
      }
    } catch {
      // fallback if direct socket allowed
    }
  }
  if (fallbackUrl) {
    return httpsGetTextFallback(fallbackUrl, fallbackFamily, Math.ceil(timeoutSec * 1000));
  }
  return { ok: false, body: "", latencyMs: 0 };
}

function extractPortFromProxyEnv(proxyUrl?: string): number | undefined {
  if (!proxyUrl) return undefined;
  try {
    const normalized = proxyUrl.includes("://") ? proxyUrl : `http://${proxyUrl}`;
    const u = new URL(normalized);
    return u.port ? Number(u.port) : undefined;
  } catch {
    return undefined;
  }
}

export class Win32PlatformAdapter implements PlatformAdapter {
  readonly platform = "win32" as const;
  private cachedSnapshot?: { at: number; promise: Promise<WinSystemRawSnapshot> };

  private getSystemSnapshot(forceFresh = false): Promise<WinSystemRawSnapshot> {
    const now = Date.now();
    if (!forceFresh && this.cachedSnapshot && now - this.cachedSnapshot.at < 1500) {
      return this.cachedSnapshot.promise;
    }
    const promise = this.collectWinSystemSnapshot();
    this.cachedSnapshot = { at: now, promise };
    return promise;
  }

  private async collectWinSystemSnapshot(): Promise<WinSystemRawSnapshot> {
    // 单次非提权只读采集：严禁读取代理密码、节点配置、进程命令行参数或敏感环境变量值
    const psScript = `
$ifMetrics = @{}
$ifConn = @{}
foreach ($ipif in @(Get-NetIPInterface -AddressFamily IPv4)) {
  $ifMetrics[[int]$ipif.InterfaceIndex] = [int]$ipif.InterfaceMetric
  $ifConn[[int]$ipif.InterfaceIndex] = ([string]$ipif.ConnectionState -eq 'Connected')
}

$adapters = @(Get-NetAdapter | ForEach-Object {
  @{
    interfaceIndex = [int]$_.ifIndex
    name = [string]$_.Name
    description = [string]$_.InterfaceDescription
    status = [string]$_.Status
  }
})

$routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object {
  $_.DestinationPrefix -and $_.DestinationPrefix -ne '255.255.255.255/32' -and $_.DestinationPrefix -notlike '224.*'
} | ForEach-Object {
  $idx = [int]$_.InterfaceIndex
  @{
    destinationPrefix = [string]$_.DestinationPrefix
    nextHop = [string]$_.NextHop
    interfaceIndex = $idx
    interfaceAlias = [string]$_.InterfaceAlias
    routeMetric = [int]$_.RouteMetric
    interfaceMetric = if ($ifMetrics.ContainsKey($idx)) { $ifMetrics[$idx] } else { 0 }
    connected = if ($ifConn.ContainsKey($idx)) { $ifConn[$idx] } else { $true }
  }
})

$dnsList = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {
  $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0
} | ForEach-Object {
  @{
    interfaceIndex = [int]$_.InterfaceIndex
    interfaceAlias = [string]$_.InterfaceAlias
    servers = @($_.ServerAddresses | ForEach-Object { [string]$_ })
  }
})

$inetKey = Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$winInet = @{
  proxyEnable = if ($null -ne $inetKey.ProxyEnable) { [int]$inetKey.ProxyEnable } else { 0 }
  proxyServer = [string]$inetKey.ProxyServer
  autoConfigUrl = [string]$inetKey.AutoConfigURL
}

$browserChoice = Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice'
$tz = Get-TimeZone
$cult = Get-Culture

$regEnv = @{}
$allowedEnvKeys = @('ANTHROPIC_BASE_URL', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')
foreach ($hivePath in @('HKCU:\\Environment', 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment')) {
  $envItem = Get-ItemProperty -Path $hivePath
  if ($envItem) {
    foreach ($k in $allowedEnvKeys) {
      $val = $envItem.$k
      if ($val -and -not $regEnv.ContainsKey($k)) {
        $regEnv[$k] = [string]$val
      }
    }
  }
}

$procs = @(Get-Process | Select-Object -Unique ProcessName, Path | ForEach-Object {
  @{
    name = [string]$_.ProcessName
    path = [string]$_.Path
  }
})

$fwProfiles = @(Get-NetFirewallProfile | ForEach-Object {
  @{
    name = [string]$_.Name
    enabled = [bool]$_.Enabled
    defaultOutboundAction = [string]$_.DefaultOutboundAction
  }
})

$fwRules = @()
$rawBlockRules = @(Get-NetFirewallRule -Direction Outbound -Enabled True -Action Block)
foreach ($r in $rawBlockRules) {
  $dn = [string]$r.DisplayName
  $nm = [string]$r.Name
  $appFilter = $r | Get-NetFirewallApplicationFilter
  $prog = if ($appFilter) { [string]$appFilter.Program } else { '' }
  if (($prog -match '(?i)claude|anthropic') -or ($dn -match '(?i)claude|anthropic')) {
    $addrFilter = $r | Get-NetFirewallAddressFilter
    $remAddr = if ($addrFilter -and $addrFilter.RemoteAddress) { ($addrFilter.RemoteAddress -join ',') } else { 'Any' }
    $fwRules += @{
      name = $nm
      displayName = $dn
      enabled = $true
      direction = 'Outbound'
      action = 'Block'
      program = $prog
      remoteAddress = $remAddr
    }
  }
}

$hasStartup = $false
$runKey = Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'
if ($runKey) {
  foreach ($prop in $runKey.PSObject.Properties) {
    if ($prop.Name -notlike 'PS*' -and (($prop.Name -match '(?i)claude|anthropic') -or ([string]$prop.Value -match '(?i)claude|anthropic'))) {
      $hasStartup = $true
    }
  }
}
$startupFolder = [Environment]::GetFolderPath('Startup')
if ($startupFolder -and (Test-Path $startupFolder)) {
  if (@(Get-ChildItem -Path $startupFolder -File | Where-Object { $_.Name -match '(?i)claude|anthropic' }).Count -gt 0) {
    $hasStartup = $true
  }
}

$wslInstalled = $false
if (Test-Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss') {
  if (@(Get-ChildItem -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss').Count -gt 0) {
    $wslInstalled = $true
  }
}

@{
  adapters = $adapters
  routes = $routes
  dnsByInterface = $dnsList
  winInet = $winInet
  defaultBrowserProgId = [string]$browserChoice.ProgId
  windowsTimezoneId = [string]$tz.Id
  cultureName = [string]$cult.Name
  regEnv = $regEnv
  processes = $procs
  firewallProfiles = $fwProfiles
  firewallBlockRules = $fwRules
  hasClaudeStartupEntry = $hasStartup
  wslInstalled = $wslInstalled
} | ConvertTo-Json -Depth 5 -Compress
`;

    const parsed = await runPowerShellJson<WinSystemRawSnapshot>(psScript, 6000);
    if (!parsed) return EMPTY_RAW_SNAPSHOT;
    return {
      adapters: Array.isArray(parsed.adapters) ? parsed.adapters : [],
      routes: Array.isArray(parsed.routes) ? parsed.routes : [],
      dnsByInterface: Array.isArray(parsed.dnsByInterface) ? parsed.dnsByInterface : [],
      winInet: parsed.winInet && typeof parsed.winInet === "object" ? parsed.winInet : {},
      defaultBrowserProgId: parsed.defaultBrowserProgId || undefined,
      windowsTimezoneId: parsed.windowsTimezoneId || undefined,
      cultureName: parsed.cultureName || undefined,
      regEnv: parsed.regEnv && typeof parsed.regEnv === "object" ? parsed.regEnv : {},
      processes: Array.isArray(parsed.processes) ? parsed.processes : [],
      firewallProfiles: Array.isArray(parsed.firewallProfiles) ? parsed.firewallProfiles : [],
      firewallBlockRules: Array.isArray(parsed.firewallBlockRules) ? parsed.firewallBlockRules : [],
      hasClaudeStartupEntry: Boolean(parsed.hasClaudeStartupEntry),
      wslInstalled: Boolean(parsed.wslInstalled),
    };
  }

  private async ensureRoutes(sysSnap: WinSystemRawSnapshot, ipToAliasMap: Map<string, string>): Promise<WinRouteEntry[]> {
    if (sysSnap.routes.length > 0) return sysSnap.routes;
    const routePrintOut = await runWinCmd("route", ["print", "-4"], 2200);
    return routePrintOut ? parseRoutePrintIpv4(routePrintOut, ipToAliasMap) : [];
  }

  async getNetworkSnapshot(): Promise<NetworkStackSnapshot> {
    const [sysSnap, winHttpOut] = await Promise.all([
      this.getSystemSnapshot(),
      runWinCmd("netsh", ["winhttp", "show", "proxy"], 1800),
    ]);

    const osIfaces = networkInterfaces();
    const { activeTunAliases, publicIpv6Interfaces, ipToAliasMap } = classifyWindowsNetworkAdapters(
      sysSnap.adapters,
      osIfaces
    );

    const routes = await this.ensureRoutes(sysSnap, ipToAliasMap);
    const primaryRoute =
      resolveWindowsRouteForIpv4(routes, "1.1.1.1") ||
      resolveWindowsRouteForIpv4(routes, "8.8.8.8");

    const activeUtunInterfaces = [...activeTunAliases];
    const defaultRouteInterface = primaryRoute?.interfaceAlias || activeUtunInterfaces[0] || "";

    // 若最长前缀匹配裁定默认路由接口本身是虚拟隧道接口但未在枚举名中命中，自动归入活跃 TUN
    if (
      defaultRouteInterface &&
      !activeUtunInterfaces.some((u) => u.toLowerCase() === defaultRouteInterface.toLowerCase()) &&
      /\b(meta|mihomo|clash|sing-box|sing_tun|flclash|nyanpasu|v2rayn|nekobox|nekoray|hiddify|wintun|tun\d*)\b/i.test(
        defaultRouteInterface
      )
    ) {
      activeUtunInterfaces.push(defaultRouteInterface);
    }

    const defaultGatewayIp =
      primaryRoute?.nextHop && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(primaryRoute.nextHop)
        ? primaryRoute.nextHop
        : undefined;

    // 按当前主路由出口接口优先 -> 活跃 TUN 接口 -> 其他活动接口顺序提取前 6 个系统 DNS
    const dnsServers: string[] = [];
    const prioritizedDnsBlocks = [...sysSnap.dnsByInterface].sort((a, b) => {
      const aIsPrimary = primaryRoute && a.interfaceAlias.toLowerCase() === primaryRoute.interfaceAlias.toLowerCase() ? 0 : 1;
      const bIsPrimary = primaryRoute && b.interfaceAlias.toLowerCase() === primaryRoute.interfaceAlias.toLowerCase() ? 0 : 1;
      if (aIsPrimary !== bIsPrimary) return aIsPrimary - bIsPrimary;
      const aIsTun = activeUtunInterfaces.some((u) => u.toLowerCase() === a.interfaceAlias.toLowerCase()) ? 0 : 1;
      const bIsTun = activeUtunInterfaces.some((u) => u.toLowerCase() === b.interfaceAlias.toLowerCase()) ? 0 : 1;
      return aIsTun - bIsTun;
    });

    for (const block of prioritizedDnsBlocks) {
      if (/(vEthernet|WSL|Hyper-V|VMware|VirtualBox|Loopback)/i.test(block.interfaceAlias)) continue;
      for (const rawSrv of block.servers) {
        const srv = rawSrv.trim();
        if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(srv) && !srv.startsWith("127.") && !dnsServers.includes(srv)) {
          dnsServers.push(srv);
          if (dnsServers.length >= 6) break;
        }
      }
      if (dnsServers.length >= 6) break;
    }

    const tailscaleMagicDns = dnsServers.includes("100.100.100.100");
    const systemProxy = parseWinInetAndWinHttpProxy(sysSnap.winInet, winHttpOut);

    // 扫描并存冲突组网/企业 VPN 进程
    const competingVpns: string[] = [];
    const procNames = sysSnap.processes.map((p) => p.name.replace(/\.exe$/i, ""));
    const vpnSignatures: [RegExp, string][] = [
      [/^tailscale$|^tailscaled$|^tailscale-ipn$/i, "Tailscale"],
      [/^zerotier-one(_x64)?$/i, "ZeroTier"],
      [/^vpnagent$|^vpnui$/i, "Cisco AnyConnect"],
      [/^PanGPS$|^PanGPA$/i, "Palo Alto GlobalProtect"],
      [/^warp-svc$|^Cloudflare\s*WARP$/i, "Cloudflare WARP"],
      [/^wireguard$/i, "WireGuard"],
      [/^openvpn$|^openvpn-gui$/i, "OpenVPN"],
      [/^SangforPromoteService$|^EasyConnect$|^aTrustAgent$/i, "Sangfor EasyConnect / aTrust"],
      [/^FortiTray$|^FortiESNAC$/i, "FortiClient VPN"],
      [/^astrill$/i, "Astrill VPN"],
    ];
    for (const [re, label] of vpnSignatures) {
      if (procNames.some((n) => re.test(n)) && !competingVpns.includes(label)) {
        competingVpns.push(label);
      }
    }

    return {
      activeUtunInterfaces,
      defaultRouteInterface,
      defaultGatewayIp,
      defaultGatewayMasked: defaultGatewayIp ? maskIp(defaultGatewayIp) : undefined,
      dnsServers,
      dnsServersMasked: dnsServers.map((ip) => maskIp(ip)),
      tailscaleMagicDns,
      icloudPrivateRelaySuspected: false,
      competingVpns,
      systemProxy,
      publicIpv6Interfaces,
    };
  }

  async probePublicExits(
    netSnap: NetworkStackSnapshot,
    options: AuditOptions
  ): Promise<{
    primaryExit?: PublicExitSnapshot;
    nonGfwExit?: PublicExitSnapshot;
    nonGfwExitIpHash?: string;
    systemProxyExit?: PublicExitSnapshot;
    ipv6Exit?: PublicExitSnapshot;
    cliExitIpHash?: string;
  }> {
    const directTracePromise = runWinCurlProbe(
      ["-4", "--noproxy", "*", "https://1.1.1.1/cdn-cgi/trace"],
      3.2,
      "https://1.1.1.1/cdn-cgi/trace",
      4
    ).then(async (res) => {
      if (res.ok && res.body.includes("ip=")) return { ...res, source: "cloudflare-1.1.1.1" };
      const fallback = await runWinCurlProbe(
        ["-4", "--noproxy", "*", "https://www.cloudflare.com/cdn-cgi/trace"],
        3.2,
        "https://www.cloudflare.com/cdn-cgi/trace",
        4
      );
      return { ...fallback, source: "cloudflare-edge" };
    });

    const ipinfoPromise = runWinCurlProbe(
      ["-4", "--noproxy", "*", "https://ipinfo.io/json"],
      3.2,
      "https://ipinfo.io/json",
      4
    );

    const shouldProbeNonGfw =
      !isHostTunHijackingDefaultRoute(netSnap) || options.topologyPreference === "router-gateway";
    const awsNonGfwPromise = shouldProbeNonGfw
      ? runWinCurlProbe(
          ["-4", "--noproxy", "*", "https://checkip.amazonaws.com"],
          2.8,
          "https://checkip.amazonaws.com",
          4
        )
      : Promise.resolve(null);

    const sysProxyEnabled =
      netSnap.systemProxy.httpEnabled ||
      netSnap.systemProxy.httpsEnabled ||
      netSnap.systemProxy.socksEnabled;
    const proxyHost = netSnap.systemProxy.proxyHost || "127.0.0.1";
    const proxyPort = sysProxyEnabled
      ? netSnap.systemProxy.proxyPort
      : extractPortFromProxyEnv(process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY);
    const proxyScheme =
      sysProxyEnabled &&
      netSnap.systemProxy.socksEnabled &&
      !netSnap.systemProxy.httpEnabled &&
      !netSnap.systemProxy.httpsEnabled
        ? "socks5h"
        : "http";

    const sysProxyPromise = proxyPort
      ? runWinCurlProbe(
          ["-4", "-x", `${proxyScheme}://${proxyHost}:${proxyPort}`, "https://www.cloudflare.com/cdn-cgi/trace"],
          3.2
        )
      : Promise.resolve(null);

    const ipv6Promise =
      netSnap.publicIpv6Interfaces.length > 0
        ? runWinCurlProbe(
            ["-6", "--noproxy", "*", "https://[2606:4700:4700::1111]/cdn-cgi/trace"],
            2.6,
            "https://[2606:4700:4700::1111]/cdn-cgi/trace",
            6
          )
        : Promise.resolve(null);

    const [directTrace, ipinfoRes, awsNonGfwRes, sysProxyTrace, ipv6Trace] = await Promise.all([
      directTracePromise,
      ipinfoPromise,
      awsNonGfwPromise,
      sysProxyPromise,
      ipv6Promise,
    ]);

    let primaryExit: PublicExitSnapshot | undefined;
    let cliExitIpHash: string | undefined;

    let ipinfoJson: Record<string, unknown> = {};
    if (ipinfoRes.ok) {
      try {
        ipinfoJson = JSON.parse(ipinfoRes.body) as Record<string, unknown>;
      } catch {
        // ignore
      }
    }

    const traceParsed = directTrace.ok ? parseCdnCgiTrace(directTrace.body) : {};
    const rawPrimaryIp = traceParsed.ip || (typeof ipinfoJson.ip === "string" ? ipinfoJson.ip : undefined);
    const rawPrimaryCountry = (
      traceParsed.loc ||
      (typeof ipinfoJson.country === "string" ? ipinfoJson.country : "UNKNOWN")
    ).toUpperCase();

    if (rawPrimaryIp) {
      const orgStr = typeof ipinfoJson.org === "string" ? ipinfoJson.org : undefined;
      const asnMatch = orgStr ? /^(AS\d+)\s*(.*)$/.exec(orgStr) : null;
      cliExitIpHash = hashIpForComparison(rawPrimaryIp, options.sessionSalt);
      primaryExit = {
        source: directTrace.source,
        ipMasked: maskIp(rawPrimaryIp),
        ipRawForLocalToggle: rawPrimaryIp,
        countryCode: rawPrimaryCountry,
        countryName: getRegionName(rawPrimaryCountry),
        region: typeof ipinfoJson.region === "string" ? ipinfoJson.region : undefined,
        city: typeof ipinfoJson.city === "string" ? ipinfoJson.city : undefined,
        asn: asnMatch ? asnMatch[1] : undefined,
        org: asnMatch ? asnMatch[2] : orgStr,
        asnType: classifyAsnOrg(orgStr),
        isSupportedRegion: !RESTRICTED_REGIONS.has(rawPrimaryCountry) && rawPrimaryCountry !== "UNKNOWN",
        isRestrictedRegion: RESTRICTED_REGIONS.has(rawPrimaryCountry),
        viaMode: "direct-socket-noproxy",
        latencyMs: directTrace.latencyMs,
      };
    }

    let systemProxyExit: PublicExitSnapshot | undefined;
    if (sysProxyTrace && sysProxyTrace.ok) {
      const sp = parseCdnCgiTrace(sysProxyTrace.body);
      if (sp.ip) {
        const cc = (sp.loc || "UNKNOWN").toUpperCase();
        systemProxyExit = {
          source: `${proxyHost}:${proxyPort}`,
          ipMasked: maskIp(sp.ip),
          ipRawForLocalToggle: sp.ip,
          countryCode: cc,
          countryName: getRegionName(cc),
          asnType: "unknown",
          isSupportedRegion: !RESTRICTED_REGIONS.has(cc) && cc !== "UNKNOWN",
          isRestrictedRegion: RESTRICTED_REGIONS.has(cc),
          viaMode: "system-proxy",
          latencyMs: sysProxyTrace.latencyMs,
        };
      }
    }

    let ipv6Exit: PublicExitSnapshot | undefined;
    if (ipv6Trace && ipv6Trace.ok) {
      const v6 = parseCdnCgiTrace(ipv6Trace.body);
      if (v6.ip) {
        const cc = (v6.loc || "UNKNOWN").toUpperCase();
        ipv6Exit = {
          source: "cloudflare-ipv6",
          ipMasked: maskIp(v6.ip),
          ipRawForLocalToggle: v6.ip,
          countryCode: cc,
          countryName: getRegionName(cc),
          asnType: "unknown",
          isSupportedRegion: !RESTRICTED_REGIONS.has(cc) && cc !== "UNKNOWN",
          isRestrictedRegion: RESTRICTED_REGIONS.has(cc),
          viaMode: "ipv6",
          latencyMs: ipv6Trace.latencyMs,
        };
      }
    }

    let nonGfwExit: PublicExitSnapshot | undefined;
    let nonGfwExitIpHash: string | undefined;
    const awsRawCandidate = awsNonGfwRes?.ok ? awsNonGfwRes.body.trim() : "";
    const validAwsIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(awsRawCandidate) ? awsRawCandidate : undefined;
    const ipinfoIp =
      typeof ipinfoJson.ip === "string" && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(ipinfoJson.ip.trim())
        ? ipinfoJson.ip.trim()
        : undefined;
    const nonGfwRawIp = validAwsIp || (traceParsed.ip ? ipinfoIp : undefined);

    if (nonGfwRawIp) {
      nonGfwExitIpHash = hashIpForComparison(nonGfwRawIp, options.sessionSalt);
      const sameAsPrimary = Boolean(cliExitIpHash && nonGfwExitIpHash === cliExitIpHash);
      const inferredCc = (
        (ipinfoIp === nonGfwRawIp && typeof ipinfoJson.country === "string"
          ? ipinfoJson.country
          : sameAsPrimary
            ? rawPrimaryCountry
            : "UNKNOWN") || "UNKNOWN"
      ).toUpperCase();
      nonGfwExit = {
        source: validAwsIp ? "aws-checkip" : "ipinfo-direct",
        ipMasked: maskIp(nonGfwRawIp),
        ipRawForLocalToggle: nonGfwRawIp,
        countryCode: inferredCc,
        countryName: getRegionName(inferredCc),
        asnType: sameAsPrimary && primaryExit ? primaryExit.asnType : "unknown",
        isSupportedRegion: !RESTRICTED_REGIONS.has(inferredCc) && inferredCc !== "UNKNOWN",
        isRestrictedRegion: RESTRICTED_REGIONS.has(inferredCc),
        viaMode: "non-gfw-echo",
        latencyMs: awsNonGfwRes?.latencyMs ?? ipinfoRes.latencyMs,
      };
    }

    return { primaryExit, nonGfwExit, nonGfwExitIpHash, systemProxyExit, ipv6Exit, cliExitIpHash };
  }

  async probeDomainMatrix(
    targets: DomainTarget[],
    proxyAudit: ProxyStaticAudit,
    primaryExit: PublicExitSnapshot | undefined,
    options: AuditOptions
  ): Promise<DomainProbeResult[]> {
    const sysSnap = await this.getSystemSnapshot();
    const osIfaces = networkInterfaces();
    const { activeTunAliases, ipToAliasMap } = classifyWindowsNetworkAdapters(sysSnap.adapters, osIfaces);
    const routes = await this.ensureRoutes(sysSnap, ipToAliasMap);
    const tunLowerSet = new Set(activeTunAliases.map((s) => s.toLowerCase()));

    return Promise.all(
      targets.map(async (target): Promise<DomainProbeResult> => {
        const isRawIp = target.category === "raw_ip";
        let resolvedIps: string[] = [];
        let hasIpv6Resolution = false;

        if (isRawIp) {
          resolvedIps = [target.host];
        } else {
          try {
            const addrs = await lookup(target.host, { all: true });
            resolvedIps = addrs.map((a) => a.address);
            hasIpv6Resolution = addrs.some((a) => a.family === 6 && isGlobalUnicastIpv6(a.address));
          } catch {
            resolvedIps = [];
          }
        }

        const firstIpv4 = resolvedIps.find((ip) => !ip.includes(":")) || "";
        const fakeIp = firstIpv4 ? isFakeIpv4(firstIpv4) : false;

        const routeDecision = firstIpv4 ? resolveWindowsRouteForIpv4(routes, firstIpv4) : null;
        const routeInterface = routeDecision?.interfaceAlias || "";
        const isTunRouted = Boolean(
          routeInterface &&
            (tunLowerSet.has(routeInterface.toLowerCase()) ||
              /\b(meta|mihomo|clash|sing-box|sing_tun|flclash|nyanpasu|v2rayn|nekobox|nekoray|hiddify|wintun|tun\d*)\b/i.test(
                routeInterface
              ))
        );

        let edgeExitIpMasked: string | undefined;
        let edgeCountry: string | undefined;
        let probeMode: "local-zero-packet" | "edge-trace" = "local-zero-packet";

        if (options.deepProbe && !target.officialAnthropic && target.host === "challenges.cloudflare.com") {
          const traceRes = await runWinCurlProbe(
            ["-4", "--noproxy", "*", `https://${target.host}/cdn-cgi/trace`],
            2.5,
            `https://${target.host}/cdn-cgi/trace`,
            4
          );
          if (traceRes.ok) {
            const parsed = parseCdnCgiTrace(traceRes.body);
            if (parsed.ip) {
              probeMode = "edge-trace";
              edgeExitIpMasked = maskIp(parsed.ip);
              edgeCountry = parsed.loc;
            }
          }
        }

        const staticRuleDecision: "proxy" | "direct" | "reject" | "unknown" = proxyAudit.configInspected
          ? proxyAudit.mode === "direct" || proxyAudit.finalMatchIsDirect
            ? "direct"
            : proxyAudit.hasStealthDomainDirectRule &&
                /(anthropic|claude|sentry|datadog|statsig|featuregates|siftscience|stripe|intercom)/i.test(
                  target.host
                )
              ? "direct"
              : "proxy"
          : "unknown";

        const isRouterMode = options.resolvedTopology === "router-gateway";
        const isPoisonedDnsIp = firstIpv4 === "0.0.0.0" || firstIpv4.startsWith("127.");
        const effectiveIntercepted = isRouterMode ? Boolean(firstIpv4 && !isPoisonedDnsIp) : isTunRouted;
        const routeDisplay = isRouterMode
          ? `${routeInterface || "Ethernet"} (GW)`
          : routeInterface || "unknown";

        let status: "pass" | "warn" | "critical" = "pass";
        let statusReason = isRouterMode
          ? {
              zh: `经局域网透明网关 (${routeInterface || "Ethernet"})${fakeIp ? " Fake-IP" : ""} 接管，与海外主出口同源`,
              en: `Routed via LAN transparent gateway (${routeInterface || "Ethernet"})${fakeIp ? " with Fake-IP" : ""}, aligned with primary exit`,
            }
          : {
              zh: `经 ${routeInterface || "WinTUN"} 接管${fakeIp ? " (Fake-IP 命中)" : ""}，与海外主出口同源`,
              en: `Routed via ${routeInterface || "WinTUN"}${fakeIp ? " (Fake-IP hijacked)" : ""}, aligned with primary exit`,
            };

        if (!firstIpv4) {
          status = "warn";
          statusReason = {
            zh: isRouterMode ? "上游网关 DNS 解析超时或被阻断" : "本地 DNS 解析超时或被阻断",
            en: isRouterMode ? "Upstream gateway DNS lookup failed or blocked" : "Local DNS lookup failed or blocked",
          };
        } else if (isPoisonedDnsIp) {
          status = "critical";
          statusReason = {
            zh: `命中 DNS 污染保留地址 (${firstIpv4})，疑似国内 DNS 抢答污染`,
            en: `Resolved to poisoned sinkhole IP (${firstIpv4}); DNS hijacked or polluted`,
          };
        } else if (!isRouterMode && !isTunRouted) {
          status = "critical";
          statusReason = {
            zh: `未走虚拟网卡！当前走物理接口 ${routeInterface || "Ethernet/WLAN"} 直连裸奔`,
            en: `Bypassing TUN! Exiting directly via physical interface ${routeInterface || "Ethernet/WLAN"}`,
          };
        } else if (!isRouterMode && staticRuleDecision === "direct") {
          status = "critical";
          statusReason = {
            zh: "虽进入 TUN 网卡，但代理分流规则将其指向了 DIRECT 本地直连",
            en: "Enters TUN, but proxy rule routes this domain to DIRECT",
          };
        } else if (primaryExit?.isRestrictedRegion) {
          status = "critical";
          statusReason = {
            zh: `当前出口位于受限地区 (${primaryExit.countryCode})`,
            en: `Current exit is in restricted region (${primaryExit.countryCode})`,
          };
        } else if (
          isRouterMode &&
          options.nonGfwMatchesPrimary === false &&
          !target.officialAnthropic &&
          target.host !== "accounts.google.com"
        ) {
          status = "critical";
          statusReason = {
            zh: "软路由疑似开启 GFWList 绕过模式：未被墙的第三方风控域名将绕过节点直连暴露真实宽带！",
            en: "Router appears in GFWList mode: unblocked telemetry/anti-fraud domain bypasses proxy directly!",
          };
        } else if (!isRouterMode && !fakeIp && !isRawIp) {
          status = "warn";
          statusReason = {
            zh: `走 ${routeInterface} 路由，但未启用 Fake-IP（实 IP 解析需防范本地 DNS 抢答泄漏）`,
            en: `Routed via ${routeInterface}, but resolved to real IP instead of Fake-IP`,
          };
        }

        return {
          host: target.host,
          category: target.category,
          officialAnthropic: target.officialAnthropic,
          label: target.label,
          riskNote: target.riskNote,
          resolvedIps: [],
          maskedResolvedIps: resolvedIps.slice(0, 3).map((ip) => maskIp(ip)),
          isFakeIp: fakeIp,
          hasIpv6Resolution,
          routeInterface: routeDisplay,
          isTunRouted: effectiveIntercepted,
          staticRuleDecision,
          edgeExitIpMasked: edgeExitIpMasked || primaryExit?.ipMasked,
          edgeCountry: edgeCountry || primaryExit?.countryCode,
          probeMode,
          status,
          statusReason,
        };
      })
    );
  }

  async auditProxyConfigSafely(options: AuditOptions): Promise<ProxyStaticAudit> {
    const sysSnap = await this.getSystemSnapshot();
    const detectedClients: string[] = [];
    const portableDirs: string[] = [];

    const clientMatchers: [RegExp, string][] = [
      [/^clash-verge$|^verge-mihomo$/i, "Clash Verge Rev (Mihomo)"],
      [/^mihomo$|^clash\.meta$/i, "Mihomo Core"],
      [/^FlClash$|^FlClashCore$/i, "FlClash"],
      [/^mihomo-party$|^clash-party$/i, "Mihomo Party"],
      [/^clash-nyanpasu$/i, "Clash Nyanpasu"],
      [/^Clash for Windows$/i, "Clash for Windows"],
      [/^v2rayN$/i, "v2rayN"],
      [/^sing-box$/i, "sing-box"],
      [/^Hiddify$|^HiddifyNext$/i, "Hiddify"],
      [/^nekobox$|^nekoray$|^Throne$/i, "NekoBox / Throne"],
    ];

    for (const proc of sysSnap.processes) {
      const cleanName = proc.name.replace(/\.exe$/i, "");
      for (const [re, label] of clientMatchers) {
        if (re.test(cleanName)) {
          if (!detectedClients.includes(label)) detectedClients.push(label);
          if (proc.path) {
            portableDirs.push(dirname(proc.path));
          }
        }
      }
    }

    const empty: ProxyStaticAudit = {
      detectedClients,
      configInspected: false,
      localListenerPorts: [],
      claudeTargetGroups: [],
      autoFallbackRiskGroups: [],
      manualSelectCautionGroups: [],
      hasDirectInProxyGroups: false,
      hasRestrictedRegionInGroups: false,
      hasStealthDomainDirectRule: false,
      finalMatchIsDirect: false,
      ruleCount: 0,
    };

    if (options.skipProxyFileRead) return empty;

    const home = homedir();
    const appData = process.env.APPDATA || join(home, "AppData", "Roaming");
    const localAppData = process.env.LOCALAPPDATA || join(home, "AppData", "Local");

    const candidateConfigs: string[] = [
      // Clash Verge Rev / Clash Verge 标准路径与绿色便携版路径
      join(appData, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
      join(localAppData, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
      join(home, ".config", "clash-verge", "clash-verge.yaml"),
      // Mihomo Party / Clash Party
      join(appData, "mihomo-party", "work", "config.yaml"),
      join(appData, "clash-party", "work", "config.yaml"),
      // FlClash
      join(appData, "com.follow", "FlClash", "config.yaml"),
      join(appData, "FlClash", "config.yaml"),
      // Clash Nyanpasu
      join(appData, "Clash Nyanpasu", "clash-config.yaml"),
      join(appData, "nyanpasu", "clash-config.yaml"),
      // Clash for Windows / Mihomo CLI
      join(home, ".config", "mihomo", "config.yaml"),
      join(home, ".config", "clash", "config.yaml"),
    ];

    for (const pDir of portableDirs) {
      candidateConfigs.unshift(
        join(pDir, "data", "clash-verge.yaml"),
        join(pDir, "data", "work", "config.yaml"),
        join(pDir, "binConfigs", "config_mihomo.yaml"),
        join(pDir, "config.yaml")
      );
    }

    for (const candidate of candidateConfigs) {
      try {
        if (existsSync(candidate) && statSync(candidate).isFile() && statSync(candidate).size < 10 * 1024 * 1024) {
          return parseClashYamlMetadataSafely(readFileSync(candidate, "utf8"), detectedClients);
        }
      } catch {
        // ignore unreadable files
      }
    }

    return empty;
  }

  async scanBinariesAndFirewall(): Promise<{ binaries: ClaudeBinaryItem[]; firewall: FirewallAudit }> {
    const sysSnap = await this.getSystemSnapshot();
    const home = homedir();
    const appData = process.env.APPDATA || join(home, "AppData", "Roaming");
    const localAppData = process.env.LOCALAPPDATA || join(home, "AppData", "Local");

    // 1. 识别第三方应用级出站防火墙 (SimpleWall / Safing Portmaster / GlassWire / TinyWall)
    const procNames = sysSnap.processes.map((p) => p.name.replace(/\.exe$/i, ""));
    const simpleWallRunning = procNames.some((n) => /^simplewall$/i.test(n));
    const thirdPartyFirewalls: string[] = [];
    if (procNames.some((n) => /^portmaster-core$|^portmaster$/i.test(n))) {
      thirdPartyFirewalls.push("Safing Portmaster");
    }
    if (procNames.some((n) => /^TinyWall$/i.test(n))) {
      thirdPartyFirewalls.push("TinyWall");
    }
    if (procNames.some((n) => /^GWCtlSrv$|^GlassWire$/i.test(n))) {
      thirdPartyFirewalls.push("GlassWire");
    }

    let simpleWallXml: string | undefined;
    for (const proc of sysSnap.processes) {
      if (/^simplewall$/i.test(proc.name.replace(/\.exe$/i, "")) && proc.path) {
        const portableProfile = join(dirname(proc.path), "profile.xml");
        if (existsSync(portableProfile) && statSync(portableProfile).size < 5 * 1024 * 1024) {
          try {
            simpleWallXml = readFileSync(portableProfile, "utf8");
          } catch {
            // ignore
          }
        }
      }
    }
    if (!simpleWallXml) {
      const swRoaming = join(appData, "Henry++", "simplewall", "profile.xml");
      if (existsSync(swRoaming) && statSync(swRoaming).size < 5 * 1024 * 1024) {
        try {
          simpleWallXml = readFileSync(swRoaming, "utf8");
        } catch {
          // ignore
        }
      }
    }

    // 2. 盘点 Windows 上全部 Claude 桌面端、Squirrel 子进程、内置 CLI、全局 CLI 与 IDE 插件
    interface DiscoveredBin {
      id: string;
      name: string;
      rawPath: string;
      kind: ClaudeBinaryItem["kind"];
      needsAuthenticodeCheck: boolean;
      viaPkgManager?: boolean;
      defaultNoteUnlocked: { zh: string; en: string };
      defaultNoteLocked: { zh: string; en: string };
    }

    const discovered: DiscoveredBin[] = [];
    const desktopRoot = join(localAppData, "AnthropicClaude");
    if (existsSync(desktopRoot)) {
      let latestAppDir = "";
      try {
        const appDirs = readdirSync(desktopRoot)
          .filter((d) => /^app-\d+/i.test(d))
          .sort()
          .reverse();
        latestAppDir = appDirs[0] || "";
      } catch {
        // ignore
      }

      const mainElectronExe =
        latestAppDir && existsSync(join(desktopRoot, latestAppDir, "claude.exe"))
          ? join(desktopRoot, latestAppDir, "claude.exe")
          : join(desktopRoot, "claude.exe");

      if (existsSync(mainElectronExe)) {
        discovered.push({
          id: "win-desktop-main",
          name: `Claude Desktop 主进程${latestAppDir ? ` (${latestAppDir})` : ""}`,
          rawPath: mainElectronExe,
          kind: "desktop-main",
          needsAuthenticodeCheck: true,
          defaultNoteLocked: {
            zh: "已受 Windows 出站防火墙 / SimpleWall 阻断直连保护",
            en: "Protected by active Windows outbound firewall / SimpleWall block rule",
          },
          defaultNoteUnlocked: {
            zh: latestAppDir
              ? "Squirrel 实际联网进程位于 app-<版本>\\claude.exe，未配出站阻断时断梯瞬间可能直连上报"
              : "未检测到生效的出站阻断规则，代理闪退时可能直连宽带上报",
            en: "Actual Electron network binary lacks outbound firewall block rule if proxy drops",
          },
        });
      }

      const squirrelUpdater = join(desktopRoot, "Update.exe");
      if (existsSync(squirrelUpdater)) {
        discovered.push({
          id: "win-desktop-updater",
          name: "Squirrel Update.exe 后台静默更新器",
          rawPath: squirrelUpdater,
          kind: "desktop-updater",
          needsAuthenticodeCheck: true,
          defaultNoteLocked: {
            zh: "后台静默更新器已纳入出站防火墙封锁范围",
            en: "Squirrel updater covered by outbound firewall block rule",
          },
          defaultNoteUnlocked: {
            zh: "独立发起版本检查的更新器子进程，只拦 claude.exe 会漏掉它",
            en: "Separate Squirrel updater binary; blocking only claude.exe misses Update.exe",
          },
        });
      }
    }

    // Microsoft Store / MSIX 版 Claude Desktop
    const windowsAppsClaude = join(localAppData, "Microsoft", "WindowsApps", "claude.exe");
    if (!existsSync(desktopRoot) && existsSync(windowsAppsClaude)) {
      discovered.push({
        id: "win-msix-desktop",
        name: "Claude Desktop (MSIX 商店版)",
        rawPath: windowsAppsClaude,
        kind: "desktop-main",
        needsAuthenticodeCheck: false,
        defaultNoteLocked: {
          zh: "MSIX 应用已纳入出站防火墙保护",
          en: "MSIX package covered by outbound firewall rule",
        },
        defaultNoteUnlocked: {
          zh: "MSIX 应用包未配置出站阻断兜底规则",
          en: "MSIX package lacks outbound firewall block rule",
        },
      });
    }

    // 桌面端自动下载的内置 claude-code
    for (const ccRoot of [join(appData, "Claude", "claude-code"), join(localAppData, "Claude", "claude-code")]) {
      if (!existsSync(ccRoot)) continue;
      try {
        const vers = readdirSync(ccRoot).filter((d) => !d.startsWith(".")).sort().reverse();
        const latestVer = vers[0] || "";
        const candidateExe = latestVer ? join(ccRoot, latestVer, "claude.exe") : join(ccRoot, "claude.exe");
        const recordPath = existsSync(candidateExe) ? candidateExe : latestVer ? join(ccRoot, latestVer) : ccRoot;
        discovered.push({
          id: "win-desktop-bundled-cli",
          name: `桌面端后台内置 claude-code${latestVer ? ` (${latestVer})` : ""}`,
          rawPath: recordPath,
          kind: "desktop-bundled-cli",
          needsAuthenticodeCheck: recordPath.toLowerCase().endsWith(".exe"),
          defaultNoteLocked: {
            zh: "后台内置 CLI 已受防火墙出站规则锁定",
            en: "Bundled claude-code locked by outbound firewall rule",
          },
          defaultNoteUnlocked: {
            zh: "桌面端自动下载的独立 CLI，升级换版本号会变目录，需同步更新路径规则或用 SimpleWall 拦截",
            en: "Auto-downloaded by Desktop; versioned path changes on update",
          },
        });
        break;
      } catch {
        // ignore
      }
    }

    // 全局终端 claude 命令盘点（where.exe claude + 主流 Windows 包管理器标准目录）
    const whereOut = await runWinCmd("where.exe", ["claude"], 1800);
    const globalCandidates = new Set<string>();
    for (const line of whereOut.split(/\r?\n/)) {
      const clean = line.trim();
      if (clean && existsSync(clean)) globalCandidates.add(clean);
    }
    const extraCliPaths = [
      join(home, ".local", "bin", "claude.exe"),
      join(localAppData, "Programs", "claude", "claude.exe"),
      join(appData, "npm", "claude.cmd"),
      join(localAppData, "pnpm", "claude.cmd"),
      join(home, ".bun", "bin", "claude.exe"),
      join(localAppData, "Volta", "bin", "claude.exe"),
      join(home, "scoop", "shims", "claude.exe"),
      join(home, "scoop", "shims", "claude.cmd"),
    ];
    if (process.env.NVM_SYMLINK) {
      extraCliPaths.push(join(process.env.NVM_SYMLINK, "claude.cmd"));
    }
    for (const p of extraCliPaths) {
      if (existsSync(p)) globalCandidates.add(p);
    }

    const immediateStaticBins: ClaudeBinaryItem[] = [];
    const seenResolvedTargets = new Set<string>();

    for (const cliPath of globalCandidates) {
      // 跳过无后缀 Git-Bash 同名包装脚本（若同目录已有 .cmd，避免同一 npm 全局包重复计入两次）
      if (!/\.(exe|cmd|bat|ps1)$/i.test(cliPath) && existsSync(`${cliPath}.cmd`)) {
        continue;
      }
      const inspected = inspectWindowsCliBinaryKind(cliPath);
      const dedupeKey = `${inspected.classification}:${inspected.resolvedBinaryPath.toLowerCase()}`;
      if (seenResolvedTargets.has(dedupeKey)) continue;
      seenResolvedTargets.add(dedupeKey);

      if (inspected.classification === "node-script") {
        immediateStaticBins.push({
          id: `win-cli-node-${cliPath}`,
          name: "全局终端 claude (Node.js 脚本运行时)",
          displayPath: sanitizePath(cliPath),
          kind: "global-cli-npm-node",
          exists: true,
          signedByAnthropic: false,
          firewallCovered: false,
          riskLevel: "critical",
          note: {
            zh: "底层实际驻留进程为 node.exe（常见于旧版 JS 包或未拉取原生 PE 二进制的包装器），Windows 防火墙无法在不误封所有 Node 开发工具的前提下单独隔离它，建议升级至新版或改用官方原生安装器。",
            en: "Executes inside generic 'node.exe', preventing per-app Windows Firewall isolation without blocking all Node tools.",
          },
        });
      } else if (inspected.classification === "uninstalled-stub") {
        immediateStaticBins.push({
          id: `win-cli-stub-${cliPath}`,
          name: "全局终端 claude (未完成 postinstall 占位脚本)",
          displayPath: sanitizePath(cliPath),
          kind: "global-cli-stub",
          exists: true,
          signedByAnthropic: false,
          firewallCovered: false,
          riskLevel: "warn",
          note: {
            zh: "检测到 `claude native binary not installed` 报错桩文件（常见于 pnpm v10 拦截 postinstall 或使用了 --ignore-scripts），当前无法运行。",
            en: "Placeholder stub ('claude native binary not installed'); postinstall was skipped.",
          },
        });
      } else if (inspected.classification === "native-pe") {
        const realExe = inspected.resolvedBinaryPath;
        const viaPkgManager = /node_modules|pnpm/i.test(realExe) || inspected.viaWrapper;
        discovered.push({
          id: `win-cli-pe-${realExe}`,
          name: viaPkgManager
            ? "全局终端 claude (npm/pnpm 分发原生 PE 二进制)"
            : "全局终端 claude (官方原生 PE 二进制)",
          rawPath: realExe,
          kind: "global-cli-native",
          needsAuthenticodeCheck: true,
          viaPkgManager,
          defaultNoteLocked: {
            zh: "已通过 Authenticode 确认为 Anthropic 官方数字签名 PE 程序，且已受出站防火墙规则锁定",
            en: "Verified Anthropic Authenticode-signed PE binary covered by outbound firewall rule",
          },
          defaultNoteUnlocked: {
            zh: "已通过 Authenticode 确认为 Anthropic 官方签名原生 claude.exe（无 node.exe 驻留），可在 Windows 防火墙 / SimpleWall 中按路径单独锁定",
            en: "Verified Anthropic-signed native claude.exe (no node.exe runtime); lock its path in Windows Firewall or SimpleWall",
          },
        });
      } else {
        immediateStaticBins.push({
          id: `win-cli-shim-${cliPath}`,
          name: "全局终端 claude (动态环境垫片脚本 / 待核验)",
          displayPath: sanitizePath(cliPath),
          kind: "global-cli-unverified-shim",
          exists: true,
          signedByAnthropic: false,
          firewallCovered: false,
          riskLevel: "warn",
          note: {
            zh: "该入口为动态版本管理器垫片（如 Scoop / fnm / nvm shim），无法静态确认最终落点 claude.exe 的官方数字签名。",
            en: "Dynamic version-manager shim; cannot statically verify underlying binary Authenticode signature.",
          },
        });
      }
    }

    // IDE 插件内置二进制扫描 (VS Code / Cursor / Windsurf / Trae)
    const ideExtDirs = [
      { label: "VS Code", dir: join(home, ".vscode", "extensions") },
      { label: "Cursor", dir: join(home, ".cursor", "extensions") },
      { label: "Windsurf", dir: join(home, ".windsurf", "extensions") },
      { label: "Trae", dir: join(home, ".trae", "extensions") },
    ];
    for (const ide of ideExtDirs) {
      try {
        if (!existsSync(ide.dir)) continue;
        const matches = readdirSync(ide.dir).filter((d) =>
          d.toLowerCase().startsWith("anthropic.claude-code-")
        );
        if (matches.length > 0) {
          const latest = matches.sort().reverse()[0];
          const extRoot = join(ide.dir, latest);
          const bundledExeCandidates = [
            join(extRoot, "resources", "native-binary", "claude.exe"),
            join(extRoot, "bin", "claude.exe"),
          ];
          const targetBin = bundledExeCandidates.find((p) => existsSync(p)) || extRoot;
          discovered.push({
            id: `win-ide-${ide.label}`,
            name: `${ide.label} 插件内置 Claude Code`,
            rawPath: targetBin,
            kind: "ide-extension-cli",
            needsAuthenticodeCheck: targetBin.toLowerCase().endsWith(".exe"),
            defaultNoteLocked: {
              zh: "IDE 插件内置二进制已纳入出站防火墙封锁范围",
              en: "IDE extension binary covered by outbound firewall rule",
            },
            defaultNoteUnlocked: {
              zh: "极易遗漏！只拦截桌面端目录会漏掉 VS Code / Cursor 插件目录内的独立 claude.exe 进程",
              en: "Path rules targeting only Claude Desktop miss IDE extension binaries!",
            },
          });
        }
      } catch {
        // ignore
      }
    }

    // 3. 批量单次调用 PowerShell Get-AuthenticodeSignature 核验全部待测 .exe 的 Anthropic 数字签名
    const exePathsToVerify = [
      ...new Set(discovered.filter((d) => d.needsAuthenticodeCheck).map((d) => d.rawPath)),
    ];
    const sigMap = new Map<string, AuthenticodeRecord>();
    if (exePathsToVerify.length > 0) {
      const jsonPathsLiteral = JSON.stringify(exePathsToVerify);
      const sigPs = `
$targets = '${jsonPathsLiteral.replace(/'/g, "''")}' | ConvertFrom-Json
$out = @()
foreach ($p in $targets) {
  if (Test-Path -LiteralPath $p) {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $out += @{
      path = [string]$p
      status = if ($s) { [string]$s.Status } else { 'UnknownError' }
      subject = if ($s -and $s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' }
      issuer = if ($s -and $s.SignerCertificate) { [string]$s.SignerCertificate.Issuer } else { '' }
    }
  }
}
ConvertTo-Json -InputObject @($out) -Compress
`;
      const sigRecords = await runPowerShellJson<AuthenticodeRecord[] | AuthenticodeRecord>(sigPs, 3800);
      const list = Array.isArray(sigRecords) ? sigRecords : sigRecords ? [sigRecords] : [];
      for (const rec of list) {
        if (rec && rec.path) {
          sigMap.set(rec.path.toLowerCase(), rec);
        }
      }
    }

    // 4. 计算 Windows Defender / SimpleWall 防火墙对所有实际落地路径的覆盖度
    const fwEval = evaluateWindowsFirewallCoverage({
      profiles: sysSnap.firewallProfiles,
      outboundRules: sysSnap.firewallBlockRules,
      targetBinaryPaths: discovered.map((d) => d.rawPath),
      simpleWallRunning,
      simpleWallXml,
      thirdPartyFirewalls,
    });

    const binaries: ClaudeBinaryItem[] = [...immediateStaticBins];

    for (const item of discovered) {
      const sigRec = sigMap.get(item.rawPath.toLowerCase());
      const authVerify = item.needsAuthenticodeCheck
        ? verifyAnthropicAuthenticode(sigRec)
        : { signedByAnthropic: true, signerSubject: undefined };

      // 若全局 PE 入口并非 Anthropic 签名（例如 Volta\bin\claude.exe 指向的 volta-shim.exe），归类为未核验垫片！
      if (item.kind === "global-cli-native" && item.needsAuthenticodeCheck && sigRec && !authVerify.signedByAnthropic) {
        binaries.push({
          id: `win-shim-pe-${item.rawPath}`,
          name: "全局终端 claude (版本管理器二进制垫片 / 非 Anthropic 签名)",
          displayPath: sanitizePath(item.rawPath),
          kind: "global-cli-unverified-shim",
          exists: true,
          signedByAnthropic: false,
          bundleOrSigningId: authVerify.signerSubject,
          firewallCovered: false,
          riskLevel: "warn",
          note: {
            zh: `该 .exe 并非 Anthropic 官方数字签名（如 Volta/Scoop 二进制垫片${authVerify.signerSubject ? `: ${authVerify.signerSubject}` : ""}），无法静态确认其转发的目标是官方原生版还是 node.exe 脚本。`,
            en: "Non-Anthropic PE shim (e.g. Volta/Scoop shim); cannot statically confirm whether delegated target is native-signed or Node-based.",
          },
        });
        continue;
      }

      const covered = fwEval.coveredPaths.has(item.rawPath);
      binaries.push({
        id: item.id,
        name: item.name,
        displayPath: sanitizePath(item.rawPath),
        kind: item.kind,
        exists: true,
        signedByAnthropic: authVerify.signedByAnthropic,
        bundleOrSigningId: authVerify.signedByAnthropic ? "Anthropic, PBC (Authenticode)" : undefined,
        firewallCovered: covered,
        riskLevel: covered ? "pass" : "warn",
        note: covered ? item.defaultNoteLocked : item.defaultNoteUnlocked,
      });
    }

    // 5. WSL2 网络模式检查（只读 `%USERPROFILE%\.wslconfig`）
    let wslNetworkingMode: "nat" | "mirrored" | "unknown" | undefined;
    if (sysSnap.wslInstalled) {
      const wslCfgPath = join(home, ".wslconfig");
      let rawWslCfg: string | undefined;
      try {
        if (existsSync(wslCfgPath) && statSync(wslCfgPath).size < 256 * 1024) {
          rawWslCfg = readFileSync(wslCfgPath, "utf8");
        }
      } catch {
        // ignore
      }
      wslNetworkingMode = parseWslConfigMode(rawWslCfg);
    }

    const desktopBins = binaries.filter(
      (b) => b.kind === "desktop-main" || b.kind === "desktop-helper" || b.kind === "desktop-updater"
    );
    const installedCliBins = binaries.filter(
      (b) =>
        b.kind === "desktop-bundled-cli" ||
        b.kind === "global-cli-native" ||
        b.kind === "global-cli-npm-node" ||
        b.kind === "global-cli-unverified-shim" ||
        b.kind === "ide-extension-cli"
    );

    const claudeAppFullyLocked =
      desktopBins.length > 0 ? desktopBins.every((b) => b.firewallCovered) : installedCliBins.length > 0 && installedCliBins.every((b) => b.firewallCovered);

    const claudeCliLocked =
      installedCliBins.length > 0
        ? installedCliBins.every((b) => b.firewallCovered) &&
          !installedCliBins.some(
            (b) => b.kind === "global-cli-npm-node" || b.kind === "global-cli-unverified-shim"
          )
        : claudeAppFullyLocked;

    return {
      binaries,
      firewall: {
        luluInstalled: simpleWallRunning,
        luluActive: simpleWallRunning || (fwEval.windowsFirewallEnabled && fwEval.matchedRuleCount > 0),
        luluCoveredRuleCount: fwEval.matchedRuleCount,
        luluCidrMisconfiguredRules: [],
        claudeAppFullyLocked,
        claudeCliLocked,
        littleSnitchDetected: thirdPartyFirewalls.length > 0,
        pfDeadlockRiskDetected: false,
        pfDeadlockFiles: [],
        pfDeadlockResidualFiles: [],
        bootRaceRisk: sysSnap.hasClaudeStartupEntry && !claudeAppFullyLocked,
        firewallBackend: fwEval.firewallBackend,
        windowsFirewallEnabled: fwEval.windowsFirewallEnabled,
        windowsOutboundBlockRuleCount: fwEval.matchedRuleCount,
        windowsLauncherStubOnlyRules: fwEval.stubOnlyOrMacroRules,
        thirdPartyFirewallDetected: thirdPartyFirewalls,
        wslDetected: sysSnap.wslInstalled,
        wslNetworkingMode,
      },
    };
  }

  async inspectEnvironmentHygiene(
    netSnap: NetworkStackSnapshot,
    proxyAudit?: ProxyStaticAudit
  ): Promise<EnvironmentHygieneSnapshot> {
    const [sysSnap, netstatOut] = await Promise.all([
      this.getSystemSnapshot(),
      runWinCmd("netstat", ["-an"], 2000),
    ]);

    const intlTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    const { systemTimezone, isMainlandTimezone } = normalizeWindowsTimezone(
      sysSnap.windowsTimezoneId,
      intlTz
    );

    const systemLocale = (
      sysSnap.cultureName ||
      process.env.LC_ALL ||
      process.env.LANG ||
      Intl.DateTimeFormat().resolvedOptions().locale
    ).trim();

    const defaultBrowser = mapWindowsProgIdToBrowser(sysSnap.defaultBrowserProgId);
    const activeListeningLoopbackPorts = extractListeningLoopbackPortsWin(netstatOut);

    const home = homedir();
    const appData = process.env.APPDATA || join(home, "AppData", "Roaming");
    let settingsJsonRaw: string | undefined;
    const settingsPath = join(home, ".claude", "settings.json");
    try {
      if (existsSync(settingsPath) && statSync(settingsPath).size < 1024 * 1024) {
        settingsJsonRaw = readFileSync(settingsPath, "utf8");
      }
    } catch {
      // ignore
    }

    // 合并当前终端环境变量与注册表持久化用户/系统环境变量（对标 macOS launchctl getenv）
    const mergedEnv: Record<string, string | undefined> = { ...sysSnap.regEnv, ...process.env };

    const settingsInspection = inspectClaudeSettingsAndProxyEnv({
      settingsJsonRaw,
      processEnv: mergedEnv,
      launchctlBaseUrl: sysSnap.regEnv.ANTHROPIC_BASE_URL,
      systemProxyPort: netSnap.systemProxy.proxyPort,
      proxyConfigListenerPorts: proxyAudit?.localListenerPorts ?? [],
      activeListeningLoopbackPorts,
    });

    // 扫描高危本地反代号池进程
    const riskyReverseProxies: string[] = [];
    const procCombined = sysSnap.processes.map((p) => `${p.name} ${p.path || ""}`).join("\n");
    for (const [re, name] of [
      [/cliproxyapi/i, "CLIProxyAPI"],
      [/sub2api/i, "Sub2API"],
      [/claude-proxy|one-api|new-api/i, "Local API Relay"],
    ] as [RegExp, string][]) {
      if (re.test(procCombined) && !riskyReverseProxies.includes(name)) {
        riskyReverseProxies.push(name);
      }
    }

    // 只读统计 MCP Server 数量与启动器文件名（绝不读取 args/env 内容！）
    let mcpServerCount = 0;
    const mcpCommandsSet = new Set<string>();
    for (const mcpCfgPath of [
      join(appData, "Claude", "claude_desktop_config.json"),
      join(home, ".claude.json"),
    ]) {
      try {
        if (existsSync(mcpCfgPath) && statSync(mcpCfgPath).size < 5 * 1024 * 1024) {
          const parsed = JSON.parse(readFileSync(mcpCfgPath, "utf8")) as Record<string, unknown>;
          const servers = parsed.mcpServers;
          if (servers && typeof servers === "object") {
            for (const entry of Object.values(servers as Record<string, unknown>)) {
              mcpServerCount += 1;
              if (entry && typeof entry === "object") {
                const cmd = (entry as Record<string, unknown>).command;
                if (typeof cmd === "string" && cmd.trim()) {
                  mcpCommandsSet.add(basename(cmd.trim()));
                }
              }
            }
          }
        }
      } catch {
        // ignore
      }
    }

    return {
      systemTimezone,
      isMainlandTimezone,
      systemLocale,
      defaultBrowser,
      hasAnthropicBaseUrl: settingsInspection.hasAnthropicBaseUrl,
      anthropicBaseUrlIsCustomThirdParty: settingsInspection.anthropicBaseUrlIsCustomThirdParty,
      settingsHasCustomBaseUrl: settingsInspection.settingsHasCustomBaseUrl,
      proxyEnvVarsPresent: settingsInspection.proxyEnvVarsPresent,
      proxyEnvConflictsWithSystem: settingsInspection.proxyEnvConflictsWithSystem,
      dedicatedLoopbackProxyPorts: settingsInspection.dedicatedLoopbackProxyPorts,
      deadLoopbackProxyPorts: settingsInspection.deadLoopbackProxyPorts,
      riskyReverseProxies,
      mcpServerCount,
      mcpCommands: [...mcpCommandsSet],
      suspiciousSettingsEnvKeys: settingsInspection.suspiciousSettingsEnvKeys,
    };
  }

  async runKillSwitchProbe(sessionSalt?: string): Promise<KillSwitchProbeSnapshot> {
    // 演练探针强制跳过 1.5s 快照缓存，确保用户刚关闭 TUN 后的实时路由状态立即反映
    await this.getSystemSnapshot(true);
    const netSnap = await this.getNetworkSnapshot();
    const tunActive = isHostTunHijackingDefaultRoute(netSnap);

    const probe = await runWinCurlProbe(
      ["-4", "--noproxy", "*", "https://1.1.1.1/cdn-cgi/trace"],
      2.5,
      "https://1.1.1.1/cdn-cgi/trace",
      4
    );

    if (!probe.ok || !probe.body.includes("ip=")) {
      return {
        tunActive,
        blocked: true,
        latencyMs: probe.latencyMs,
      };
    }

    const parsed = parseCdnCgiTrace(probe.body);
    return {
      tunActive,
      blocked: false,
      latencyMs: probe.latencyMs,
      leakedIpMasked: parsed.ip ? maskIp(parsed.ip) : undefined,
      leakedIpHash: parsed.ip && sessionSalt ? hashIpForComparison(parsed.ip, sessionSalt) : undefined,
      leakedCountry: parsed.loc?.toUpperCase(),
    };
  }
}

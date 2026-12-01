import { closeSync, existsSync, openSync, readSync, realpathSync } from "node:fs";
import type { NetworkInterfaceInfo } from "node:os";
import { dirname, extname, resolve } from "node:path";
import { isFakeIpv4, isGlobalUnicastIpv6, isMainlandCarrierIpv6, maskIp, sanitizePath } from "../core/privacy.js";

export interface WinRouteEntry {
  destinationPrefix: string;
  nextHop: string;
  interfaceIndex: number;
  interfaceAlias: string;
  routeMetric: number;
  interfaceMetric: number;
  connected?: boolean;
}

export interface WinAdapterEntry {
  interfaceIndex: number;
  name: string;
  description: string;
  status: string;
}

export interface WinFirewallProfileEntry {
  name: string;
  enabled: boolean;
  defaultOutboundAction?: string;
}

export interface WinFirewallRuleEntry {
  name: string;
  displayName: string;
  enabled: boolean;
  direction: string;
  action: string; // "Block" | "Allow" | "4" | "2"
  program: string;
  remoteAddress: string;
}

export interface AuthenticodeRecord {
  path: string;
  status: string;
  subject: string;
  issuer?: string;
}

const VIRTUAL_SWITCH_IGNORE_RE =
  /(vEthernet|WSL|Hyper-V|VMware|VirtualBox|VBoxNet|Docker|Loopback|Bluetooth|Teredo|isatap|6to4|NPcap|WinPcap)/i;

const MESH_OR_CORP_VPN_RE =
  /(tailscale|zerotier|radmin|hamachi|anyconnect|cisco|pangp|globalprotect|fortissl|forticlient|sangfor|easyconnect)/i;

const PROXY_TUN_ADAPTER_RE =
  /\b(meta|mihomo|clash|sing-box|sing_tun|flclash|nyanpasu|v2rayn|nekobox|nekoray|hiddify|xray|wintun|tun\d*|tap-windows)\b|(clash|mihomo|sing-box|wintun\s+userspace\s+tunnel|wireguard\s+tunnel)/i;

export function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

export function netmaskToPrefixLen(maskStr: string): number | null {
  const n = ipv4ToUint32(maskStr);
  if (n === null) return null;
  let bits = 0;
  let seenZero = false;
  for (let i = 31; i >= 0; i--) {
    const bit = (n >>> i) & 1;
    if (bit === 1) {
      if (seenZero) return null;
      bits++;
    } else {
      seenZero = true;
    }
  }
  return bits;
}

/**
 * Windows 内核级 IPv4 最长前缀匹配 (LPM) + 最低跃点数 (RouteMetric + InterfaceMetric) 路由决策器。
 * 精准支持 Clash / Mihomo / Sing-box / WinTUN 常用的 `0.0.0.0/1 + 128.0.0.0/1` 或四段 `/2` 拆分子网劫持，
 * 以及多条并存 `0.0.0.0/0` 默认路由的真实出站网卡裁决。
 */
export function resolveWindowsRouteForIpv4(
  routes: WinRouteEntry[],
  targetIp: string
): { interfaceAlias: string; interfaceIndex: number; nextHop?: string; prefixLen: number } | null {
  const targetInt = ipv4ToUint32(targetIp);
  if (targetInt === null) return null;

  let best: {
    interfaceAlias: string;
    interfaceIndex: number;
    nextHop?: string;
    prefixLen: number;
    totalMetric: number;
  } | null = null;

  for (const r of routes) {
    if (r.connected === false) continue;
    const slashIdx = r.destinationPrefix.indexOf("/");
    if (slashIdx <= 0) continue;
    const netStr = r.destinationPrefix.slice(0, slashIdx).trim();
    const prefixLen = Number(r.destinationPrefix.slice(slashIdx + 1).trim());
    if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) continue;
    // 跳过本机广播与回环路由（除非查询目标本身是 127.x）
    if (netStr.startsWith("127.") && !targetIp.startsWith("127.")) continue;
    if (prefixLen === 32 && (netStr === "255.255.255.255" || netStr.endsWith(".255")) && netStr !== targetIp) {
      continue;
    }

    const netInt = ipv4ToUint32(netStr);
    if (netInt === null) continue;

    const maskInt = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
    if (((targetInt & maskInt) >>> 0) !== ((netInt & maskInt) >>> 0)) {
      continue;
    }

    const totalMetric = (Number(r.routeMetric) || 0) + (Number(r.interfaceMetric) || 0);
    if (
      !best ||
      prefixLen > best.prefixLen ||
      (prefixLen === best.prefixLen && totalMetric < best.totalMetric)
    ) {
      const cleanHop = (r.nextHop || "").trim();
      best = {
        interfaceAlias: (r.interfaceAlias || "").trim() || `ifIndex#${r.interfaceIndex}`,
        interfaceIndex: r.interfaceIndex,
        nextHop: cleanHop && cleanHop !== "0.0.0.0" && cleanHop !== "On-link" ? cleanHop : undefined,
        prefixLen,
        totalMetric,
      };
    }
  }

  return best
    ? {
        interfaceAlias: best.interfaceAlias,
        interfaceIndex: best.interfaceIndex,
        nextHop: best.nextHop,
        prefixLen: best.prefixLen,
      }
    : null;
}

/**
 * 兜底解析 `route print -4` 文本输出中的活跃 IPv4 路由表（当受限环境禁用 PowerShell Get-NetRoute 时使用）
 */
export function parseRoutePrintIpv4(
  routePrintText: string,
  ipToAliasMap: Map<string, string> = new Map()
): WinRouteEntry[] {
  const entries: WinRouteEntry[] = [];
  for (const rawLine of routePrintText.split(/\r?\n/)) {
    const line = rawLine.trim();
    // 匹配: 0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)$/.exec(
      line
    );
    if (!m) continue;
    const [, dest, mask, gw, ifaceIp, metricStr] = m;
    const prefixLen = netmaskToPrefixLen(mask);
    if (prefixLen === null) continue;
    const alias = ipToAliasMap.get(ifaceIp) || ifaceIp;
    const hop = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(gw) ? gw : "0.0.0.0";
    entries.push({
      destinationPrefix: `${dest}/${prefixLen}`,
      nextHop: hop,
      interfaceIndex: 0,
      interfaceAlias: alias,
      routeMetric: Number(metricStr) || 0,
      interfaceMetric: 0,
      connected: true,
    });
  }
  return entries;
}

/**
 * 识别活跃代理虚拟网卡 (WinTUN / Meta / Mihomo / Sing-box 等) 与物理网卡公网 IPv6 地址，
 * 排除 Hyper-V / WSL / VMware 内部网桥与 Tailscale / ZeroTier 组网网卡误判。
 */
export function classifyWindowsNetworkAdapters(
  adapters: WinAdapterEntry[],
  osIfaces: NodeJS.Dict<NetworkInterfaceInfo[]>
): {
  activeTunAliases: string[];
  publicIpv6Interfaces: { iface: string; addressMasked: string; isMainlandCarrier: boolean }[];
  adapterMapByIndex: Map<number, WinAdapterEntry>;
  ipToAliasMap: Map<string, string>;
} {
  const adapterMapByIndex = new Map<number, WinAdapterEntry>();
  const descByName = new Map<string, string>();
  const statusByName = new Map<string, string>();
  for (const a of adapters) {
    adapterMapByIndex.set(a.interfaceIndex, a);
    descByName.set(a.name.toLowerCase(), a.description || "");
    statusByName.set(a.name.toLowerCase(), (a.status || "").toLowerCase());
  }

  const activeTunSet = new Set<string>();
  const publicIpv6Interfaces: { iface: string; addressMasked: string; isMainlandCarrier: boolean }[] = [];
  const ipToAliasMap = new Map<string, string>();

  for (const [name, addrs] of Object.entries(osIfaces)) {
    if (!addrs || addrs.length === 0) continue;
    const desc = descByName.get(name.toLowerCase()) || "";
    const status = statusByName.get(name.toLowerCase());
    if (status && status !== "up" && status !== "connected") continue;

    for (const addr of addrs) {
      if (addr.family === "IPv4" && !addr.internal) {
        ipToAliasMap.set(addr.address, name);
      }
    }

    const combinedLabel = `${name} ${desc}`;
    const isIgnoredVirtualBridge = VIRTUAL_SWITCH_IGNORE_RE.test(combinedLabel);
    const isMeshOrCorpVpn = MESH_OR_CORP_VPN_RE.test(combinedLabel);
    const hasIpv4 = addrs.some((a) => a.family === "IPv4" && !a.internal);
    const hasFakeIpv4Addr = addrs.some((a) => a.family === "IPv4" && isFakeIpv4(a.address));

    const isProxyTun =
      !isIgnoredVirtualBridge &&
      hasIpv4 &&
      (hasFakeIpv4Addr || (!isMeshOrCorpVpn && PROXY_TUN_ADAPTER_RE.test(combinedLabel)));

    if (isProxyTun) {
      activeTunSet.add(name);
    }

    if (!isProxyTun && !isIgnoredVirtualBridge) {
      for (const a of addrs) {
        if (a.family === "IPv6" && !a.internal && isGlobalUnicastIpv6(a.address)) {
          publicIpv6Interfaces.push({
            iface: name,
            addressMasked: maskIp(a.address),
            isMainlandCarrier: isMainlandCarrierIpv6(a.address),
          });
        }
      }
    }
  }

  return {
    activeTunAliases: [...activeTunSet],
    publicIpv6Interfaces,
    adapterMapByIndex,
    ipToAliasMap,
  };
}

/**
 * 解析 Windows 注册表 WinINET (`Internet Settings`) 与 `netsh winhttp` 系统代理配置
 */
export function parseWinInetAndWinHttpProxy(
  winInet: { proxyEnable?: number | boolean; proxyServer?: string; autoConfigUrl?: string },
  winHttpOut = ""
): {
  httpEnabled: boolean;
  httpsEnabled: boolean;
  socksEnabled: boolean;
  proxyHost?: string;
  proxyPort?: number;
} {
  const enabled = winInet.proxyEnable === 1 || winInet.proxyEnable === true;
  const rawServer = (winInet.proxyServer || "").trim();

  let httpEnabled = false;
  let httpsEnabled = false;
  let socksEnabled = false;
  let proxyHost: string | undefined;
  let proxyPort: number | undefined;

  const extractHostPort = (endpoint: string): { host: string; port: number } | null => {
    const clean = endpoint.trim().replace(/^[a-z0-9+.-]+:\/\//i, "").replace(/\/.*$/, "");
    const m = /^(\[[^\]]+\]|[^:;\s]+):(\d{1,5})$/.exec(clean);
    if (!m) return null;
    const p = Number(m[2]);
    if (p <= 0 || p > 65535) return null;
    return { host: m[1].replace(/^\[|\]$/g, ""), port: p };
  };

  if (enabled && rawServer) {
    if (rawServer.includes("=")) {
      // 分协议格式: http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891
      for (const seg of rawServer.split(";")) {
        const eqIdx = seg.indexOf("=");
        if (eqIdx <= 0) continue;
        const proto = seg.slice(0, eqIdx).trim().toLowerCase();
        const ep = extractHostPort(seg.slice(eqIdx + 1));
        if (!ep) continue;
        if (proto === "http") httpEnabled = true;
        else if (proto === "https") httpsEnabled = true;
        else if (proto.startsWith("socks")) socksEnabled = true;
        if (!proxyPort || proto === "https" || proto === "http") {
          proxyHost = ep.host;
          proxyPort = ep.port;
        }
      }
    } else {
      const ep = extractHostPort(rawServer);
      if (ep) {
        if (/^socks/i.test(rawServer)) {
          socksEnabled = true;
        } else {
          httpEnabled = true;
          httpsEnabled = true;
        }
        proxyHost = ep.host;
        proxyPort = ep.port;
      }
    }
  }

  // PAC 脚本模式兜底提取本地代理端口（如 http://127.0.0.1:7890/pac）
  if (!proxyPort && winInet.autoConfigUrl) {
    try {
      const u = new URL(winInet.autoConfigUrl.trim());
      if ((u.hostname === "127.0.0.1" || u.hostname === "localhost") && u.port) {
        httpEnabled = true;
        httpsEnabled = true;
        proxyHost = u.hostname;
        proxyPort = Number(u.port);
      }
    } catch {
      // ignore invalid PAC url
    }
  }

  // WinHTTP 系统服务级代理兜底
  if (!proxyPort && winHttpOut && !/Direct access/i.test(winHttpOut) && !/直接访问/.test(winHttpOut)) {
    const m = /(\b(?:\d{1,3}\.){3}\d{1,3}|localhost):(\d{1,5})/i.exec(winHttpOut);
    if (m) {
      const p = Number(m[2]);
      if (p > 0 && p <= 65535) {
        httpEnabled = true;
        httpsEnabled = true;
        proxyHost = m[1];
        proxyPort = p;
      }
    }
  }

  return {
    httpEnabled,
    httpsEnabled,
    socksEnabled,
    proxyHost,
    proxyPort,
  };
}

/**
 * 归一化 Windows 时区 ID (`China Standard Time` 等) 与 IANA 时区，精准识别中国大陆时区特征
 */
export function normalizeWindowsTimezone(
  windowsTzId?: string,
  intlTz?: string
): { systemTimezone: string; isMainlandTimezone: boolean } {
  const wId = (windowsTzId || "").trim();
  const iana = (intlTz || "").trim();

  const winToIana: Record<string, string> = {
    "China Standard Time": "Asia/Shanghai",
    "Taipei Standard Time": "Asia/Taipei",
    "Singapore Standard Time": "Asia/Singapore",
    "Tokyo Standard Time": "Asia/Tokyo",
    "Korea Standard Time": "Asia/Seoul",
    "Pacific Standard Time": "America/Los_Angeles",
    "Eastern Standard Time": "America/New_York",
    "Central Standard Time": "America/Chicago",
    "Mountain Standard Time": "America/Denver",
    "GMT Standard Time": "Europe/London",
    "W. Europe Standard Time": "Europe/Berlin",
    UTC: "UTC",
  };

  const resolvedIana = iana && iana !== "UTC" ? iana : winToIana[wId] || iana || wId || "UTC";
  const isMainlandTimezone =
    /^China Standard Time$/i.test(wId) ||
    /^(Asia\/Shanghai|Asia\/Chongqing|Asia\/Urumqi|Asia\/Harbin|PRC)$/i.test(resolvedIana);

  const display =
    wId && resolvedIana && wId.toLowerCase() !== resolvedIana.toLowerCase() && /^China Standard Time$/i.test(wId)
      ? `${resolvedIana} (${wId})`
      : resolvedIana;

  return { systemTimezone: display, isMainlandTimezone };
}

export function mapWindowsProgIdToBrowser(progId?: string): string {
  const p = (progId || "").trim().toLowerCase();
  if (!p) return "Microsoft Edge (Windows Default)";
  if (p.includes("brave")) return "Brave Browser";
  if (p.includes("msedge")) return "Microsoft Edge";
  if (p.includes("chrome")) return "Google Chrome";
  if (p.includes("firefox")) return "Mozilla Firefox";
  if (p.includes("arc")) return "Arc Browser";
  if (p.includes("vivaldi")) return "Vivaldi";
  if (p.includes("opera")) return "Opera";
  if (p.includes("cent")) return "Cent Browser";
  if (p.includes("360")) return "360 Browser";
  if (p.includes("qqbrowser")) return "QQ Browser";
  if (p.includes("quark")) return "Quark Browser";
  if (p.includes("ego")) return "Ego Browser";
  return progId!.trim();
}

/**
 * 解析 Windows `netstat -ano` 中的本地监听 TCP 端口（同时兼容 IPv4 `127.0.0.1:7897`、`0.0.0.0:7897` 与 IPv6 `[::1]:7897`、`[::]:7897`）
 */
export function extractListeningLoopbackPortsWin(netstatOut: string): number[] {
  const ports = new Set<number>();
  for (const line of netstatOut.split(/\r?\n/)) {
    if (!/\bLISTENING\b/i.test(line)) continue;
    const m = /(?:127\.0\.0\.1|0\.0\.0\.0|\[::1?\]):(\d{1,5})\s/i.exec(line);
    if (m) {
      const p = Number(m[1]);
      if (p > 0 && p <= 65535) ports.add(p);
    }
  }
  return [...ports];
}

export type WinCliBinaryClassification =
  | "native-pe"
  | "node-script"
  | "uninstalled-stub"
  | "unknown-shim";

export interface WinCliBinaryInspection {
  classification: WinCliBinaryClassification;
  isNodeScript: boolean;
  isPe: boolean;
  viaWrapper: boolean;
  resolvedBinaryPath: string;
}

/**
 * 检查文件是否为标准 Windows PE (`MZ` + `PE\0\0`) 原生可执行程序
 */
export function hasWindowsPeMagic(filePath: string): boolean {
  try {
    const fd = openSync(filePath, "r");
    const header = Buffer.alloc(64);
    const read1 = readSync(fd, header, 0, 64, 0);
    if (read1 < 64 || header[0] !== 0x4d || header[1] !== 0x5a) {
      closeSync(fd);
      return false;
    }
    const peOffset = header.readUInt32LE(0x3c);
    if (peOffset < 64 || peOffset > 1024 * 1024) {
      closeSync(fd);
      return true;
    }
    const sig = Buffer.alloc(4);
    const read2 = readSync(fd, sig, 0, 4, peOffset);
    closeSync(fd);
    return read2 === 4 && sig[0] === 0x50 && sig[1] === 0x45 && sig[2] === 0x00 && sig[3] === 0x00;
  } catch {
    return false;
  }
}

/**
 * 深度追踪 Windows 全局 `claude` 入口（`.exe`、npm/pnpm `.cmd`、PowerShell `.ps1`、Git-Bash 无后缀脚本、Scoop/Volta 垫片），
 * 精准区分四类状态：
 * - `native-pe`: 指向原生 Windows PE `.exe`（再交由 Authenticode 数字签名验证是否为 Anthropic 官方编译）
 * - `node-script`: 指向 `node.exe` / `bun.exe` / `deno.exe` 执行 `.js` / `.cjs`（防火墙无法单独按签名隔离）
 * - `uninstalled-stub`: 跳过 `postinstall` 残留的报错桩文件
 * - `unknown-shim`: Scoop / Volta / fnm / nvm 等无法静态确认落点签名的动态分发器
 */
export function inspectWindowsCliBinaryKind(filePath: string, depth = 0): WinCliBinaryInspection {
  if (depth > 4) {
    return {
      classification: "unknown-shim",
      isNodeScript: false,
      isPe: false,
      viaWrapper: depth > 0,
      resolvedBinaryPath: filePath,
    };
  }

  let realTarget = filePath;
  try {
    realTarget = realpathSync(filePath);
  } catch {
    // keep original path
  }

  try {
    // 排除明确的动态垫片目录名（如 scoop\shims\claude.exe 或 Volta\bin\claude.exe，由外层结合 Authenticode 进一步兜底）
    if (hasWindowsPeMagic(realTarget)) {
      return {
        classification: "native-pe",
        isNodeScript: false,
        isPe: true,
        viaWrapper: depth > 0,
        resolvedBinaryPath: realTarget,
      };
    }

    const fd = openSync(realTarget, "r");
    const buf = Buffer.alloc(6144);
    const bytesRead = readSync(fd, buf, 0, 6144, 0);
    closeSync(fd);

    const text = buf.subarray(0, bytesRead).toString("utf8");
    const ext = extname(realTarget).toLowerCase();
    const baseDir = dirname(realTarget);

    if (/claude native binary not installed/i.test(text)) {
      return {
        classification: "uninstalled-stub",
        isNodeScript: false,
        isPe: false,
        viaWrapper: depth > 0,
        resolvedBinaryPath: realTarget,
      };
    }

    if (
      ext === ".js" ||
      ext === ".cjs" ||
      ext === ".mjs" ||
      (text.startsWith("#!") && /\b(node|bun|deno)\b/i.test(text.split(/\r?\n/, 1)[0] || ""))
    ) {
      return {
        classification: "node-script",
        isNodeScript: true,
        isPe: false,
        viaWrapper: depth > 0,
        resolvedBinaryPath: realTarget,
      };
    }

    // 解析 npm / pnpm 在 Windows 生成的 `.cmd` / `.bat` / `.ps1` / POSIX 包装脚本
    if (/\b(scoop|volta|volta-shim|fnm|nvm|asdf|mise)\b/i.test(text) && !/@anthropic-ai[\\/]+claude-code/i.test(text)) {
      return {
        classification: "unknown-shim",
        isNodeScript: false,
        isPe: false,
        viaWrapper: true,
        resolvedBinaryPath: realTarget,
      };
    }

    // 提取脚本中引用的相对目标路径（兼容 `%dp0%\...`、`%~dp0\...`、`$basedir/...`）
    const relPathRegex =
      /(?:%~?dp0%?|(?:\$\{?basedir\}?))[\\/]+([^\s"'%*;&|]+(?:\.(?:exe|c?js|mjs|cmd))?)/gi;
    let match: RegExpExecArray | null;
    const candidates: string[] = [];
    while ((match = relPathRegex.exec(text)) !== null) {
      const rawRel = match[1].replace(/\\/g, "/");
      // 跳过纯 node.exe 本身（npm cmd 模板第一段 `IF EXIST "%dp0%\node.exe"` 只是找解释器！）
      if (/^node(?:\.exe)?$/i.test(rawRel)) continue;
      candidates.push(resolve(baseDir, rawRel));
    }

    for (const cand of candidates) {
      if (existsSync(cand) && cand !== realTarget) {
        const inner = inspectWindowsCliBinaryKind(cand, depth + 1);
        return { ...inner, viaWrapper: true };
      }
      if (/\.(c?js|mjs)$/i.test(cand)) {
        return {
          classification: "node-script",
          isNodeScript: true,
          isPe: false,
          viaWrapper: true,
          resolvedBinaryPath: cand,
        };
      }
    }

    // 若脚本显式调用 node/bun/deno 运行 JS
    if (/\b(?:node|bun|deno)(?:\.exe)?["']?\s+.*?\.(?:c?js|mjs)\b/i.test(text) || /_prog=node\b/i.test(text)) {
      return {
        classification: "node-script",
        isNodeScript: true,
        isPe: false,
        viaWrapper: true,
        resolvedBinaryPath: realTarget,
      };
    }
  } catch {
    // ignore
  }

  return {
    classification: "unknown-shim",
    isNodeScript: false,
    isPe: false,
    viaWrapper: depth > 0,
    resolvedBinaryPath: realTarget,
  };
}

/**
 * 校验 PowerShell `Get-AuthenticodeSignature` 返回的数字签名是否属于 Anthropic 官方发布签名
 */
export function verifyAnthropicAuthenticode(sig?: AuthenticodeRecord): {
  signedByAnthropic: boolean;
  signerSubject?: string;
} {
  if (!sig) return { signedByAnthropic: false };
  const statusOk = /^Valid$/i.test((sig.status || "").trim());
  const subj = (sig.subject || "").trim();
  const signedByAnthropic = statusOk && /\bAnthropic\b/i.test(subj);
  return {
    signedByAnthropic,
    signerSubject: subj || undefined,
  };
}

/**
 * 只读解析开源 WFP 防火墙 SimpleWall (`%APPDATA%\Henry++\simplewall\profile.xml`) 的应用封锁状态
 */
export function parseSimpleWallXml(xmlText: string): {
  activeDefaultBlockMode: boolean;
  blockedExePaths: string[];
  allowedUnrestrictedExePaths: string[];
} {
  if (!xmlText.trim()) {
    return { activeDefaultBlockMode: false, blockedExePaths: [], allowedUnrestrictedExePaths: [] };
  }
  // SimpleWall 默认采用白名单模式（未显式 is_enabled="true" 放行的程序默认全部阻断；或通过 rule_block 阻断）
  const itemRegex = /<item\b([^>]*?)\/?>/gi;
  const blockedExePaths: string[] = [];
  const allowedUnrestrictedExePaths: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = itemRegex.exec(xmlText)) !== null) {
    const attrs = m[1];
    const pathMatch = /\bpath="([^"]+)"/i.exec(attrs);
    if (!pathMatch) continue;
    const p = pathMatch[1].trim();
    const enabled = /\bis_enabled="true"/i.test(attrs);
    const isBlock = /\bis_block="true"/i.test(attrs);
    if (isBlock && enabled) {
      blockedExePaths.push(p.toLowerCase());
    } else if (enabled && !isBlock) {
      allowedUnrestrictedExePaths.push(p.toLowerCase());
    }
  }
  return {
    activeDefaultBlockMode: /<apps\b/i.test(xmlText),
    blockedExePaths,
    allowedUnrestrictedExePaths,
  };
}

/**
 * 审计 Windows Defender 高级安全防火墙出站规则与 SimpleWall / Portmaster 覆盖度，
 * 并专门揪出「仅锁外层 Squirrel 启动壳 `AnthropicClaude\claude.exe` 而漏锁 `app-x.y.z\claude.exe`」
 * 以及「规则路径包含未展开 `%LOCALAPPDATA%` 环境变量宏导致 WFP 失效」的 Windows 高频误配陷阱。
 */
export function evaluateWindowsFirewallCoverage(params: {
  profiles: WinFirewallProfileEntry[];
  outboundRules: WinFirewallRuleEntry[];
  targetBinaryPaths: string[];
  simpleWallRunning: boolean;
  simpleWallXml?: string;
  thirdPartyFirewalls: string[];
}): {
  windowsFirewallEnabled: boolean;
  coveredPaths: Set<string>;
  matchedRuleCount: number;
  stubOnlyOrMacroRules: string[];
  firewallBackend?: string;
} {
  const coveredPaths = new Set<string>();
  const stubOnlyOrMacroRules: string[] = [];

  const anyProfileKnown = params.profiles.length > 0;
  const windowsFirewallEnabled = anyProfileKnown
    ? params.profiles.some((p) => p.enabled) && !params.profiles.every((p) => !p.enabled)
    : true;
  // 更严格：若存在 Public / Private 任一关闭，视为系统防火墙未完整启用
  const allStandardProfilesEnabled =
    anyProfileKnown &&
    params.profiles
      .filter((p) => /^(Domain|Private|Public)$/i.test(p.name))
      .every((p) => p.enabled);

  const normPath = (p: string): string => p.trim().replace(/\//g, "\\").toLowerCase();
  const normalizedTargets = params.targetBinaryPaths.map((p) => ({
    raw: p,
    norm: normPath(p),
  }));

  const hasAppVersionedDesktop = normalizedTargets.some((t) =>
    /\\anthropicclaude\\app-[^\\]+\\claude\.exe$/i.test(t.norm)
  );

  let matchedRuleCount = 0;
  let sawVersionedDesktopBlock = false;
  let sawRootStubBlockName: string | undefined;

  if (allStandardProfilesEnabled) {
    // 情况 1：防火墙全局默认出站策略本身设为 Block
    const defaultOutboundBlocked = params.profiles
      .filter((p) => /^(Private|Public)$/i.test(p.name))
      .every((p) => /^Block$/i.test(p.defaultOutboundAction || ""));
    if (defaultOutboundBlocked) {
      for (const t of normalizedTargets) coveredPaths.add(t.raw);
      matchedRuleCount += 1;
    }

    // 情况 2：检查针对具体程序路径的启用态 Outbound Block 规则
    for (const rule of params.outboundRules) {
      if (!rule.enabled) continue;
      if (!/^(Block|4)$/i.test(String(rule.action || "").trim())) continue;
      const progRaw = (rule.program || "").trim();
      if (!progRaw || /^Any$/i.test(progRaw)) continue;

      const label = rule.displayName || rule.name || sanitizePath(progRaw);

      // 排雷 A：路径含未展开的 %USERPROFILE% / %APPDATA%（非 %SystemRoot%）导致内核 WFP 无法匹配用户目录进程
      if (/%((?:LOCAL)?APPDATA|USERPROFILE|HOMEPATH)%/i.test(progRaw) && /claude|anthropic/i.test(progRaw)) {
        stubOnlyOrMacroRules.push(`${label} (含未展开环境变量宏 ${sanitizePath(progRaw)})`);
        continue;
      }

      const progNorm = normPath(progRaw);
      const remote = (rule.remoteAddress || "Any").trim();
      // 确认阻断范围覆盖公网（Any / Internet，或排除 198.18.0.0/15 的公网地址段，而非仅拦单 IP）
      const blocksPublicWan =
        !remote ||
        /^(Any|Internet|\*)$/i.test(remote) ||
        remote.includes("-") ||
        remote.includes("/") ||
        remote.split(",").length >= 3;

      if (!blocksPublicWan) continue;

      if (/\\anthropicclaude\\claude\.exe$/i.test(progNorm)) {
        sawRootStubBlockName = label;
      }
      if (/\\anthropicclaude\\app-[^\\]+\\claude\.exe$/i.test(progNorm)) {
        sawVersionedDesktopBlock = true;
      }

      for (const t of normalizedTargets) {
        if (t.norm === progNorm) {
          coveredPaths.add(t.raw);
          matchedRuleCount += 1;
        }
      }
    }

    if (hasAppVersionedDesktop && sawRootStubBlockName && !sawVersionedDesktopBlock) {
      stubOnlyOrMacroRules.push(`${sawRootStubBlockName} (仅锁外层启动壳，未锁 app-*\\claude.exe)`);
    }
  }

  // 情况 3：SimpleWall 活跃防护覆盖检查
  let usedSimpleWall = false;
  if (params.simpleWallRunning && params.simpleWallXml) {
    const sw = parseSimpleWallXml(params.simpleWallXml);
    for (const t of normalizedTargets) {
      const explicitlyBlocked = sw.blockedExePaths.includes(t.norm);
      const blockedByWhitelistMode =
        sw.activeDefaultBlockMode && !sw.allowedUnrestrictedExePaths.includes(t.norm);
      if (explicitlyBlocked || blockedByWhitelistMode) {
        coveredPaths.add(t.raw);
        usedSimpleWall = true;
        matchedRuleCount += 1;
      }
    }
  }

  const firewallBackend = usedSimpleWall
    ? "SimpleWall (WFP)"
    : params.thirdPartyFirewalls[0]
      ? params.thirdPartyFirewalls[0]
      : coveredPaths.size > 0
        ? "Windows Defender Firewall"
        : undefined;

  return {
    windowsFirewallEnabled: allStandardProfilesEnabled,
    coveredPaths,
    matchedRuleCount,
    stubOnlyOrMacroRules,
    firewallBackend,
  };
}

export function parseWslConfigMode(wslConfigRaw?: string): "nat" | "mirrored" {
  if (!wslConfigRaw) return "nat";
  for (const rawLine of wslConfigRaw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const m = /^networkingMode\s*=\s*(\S+)/i.exec(line);
    if (m && m[1].toLowerCase() === "mirrored") {
      return "mirrored";
    }
  }
  return "nat";
}

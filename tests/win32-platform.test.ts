import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import type { NetworkInterfaceInfo } from "node:os";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { REGION_NAMES } from "../src/core/domains.js";
import { isHostTunHijackingDefaultRoute, resolveProxyTopology, runFullAudit } from "../src/core/engine.js";
import { hashIpForComparison, maskIp, sanitizePath } from "../src/core/privacy.js";
import { evaluateAuditScores } from "../src/core/scorer.js";
import type { AuditOptions, PlatformAdapter } from "../src/platforms/types.js";
import {
  classifyWindowsNetworkAdapters,
  evaluateWindowsFirewallCoverage,
  extractListeningLoopbackPortsWin,
  hasWindowsPeMagic,
  inspectWindowsCliBinaryKind,
  mapWindowsProgIdToBrowser,
  normalizeWindowsTimezone,
  parseRoutePrintIpv4,
  parseSimpleWallXml,
  parseWinInetAndWinHttpProxy,
  parseWslConfigMode,
  resolveWindowsRouteForIpv4,
  verifyAnthropicAuthenticode,
  type WinRouteEntry,
} from "../src/platforms/win32-parser.js";
import { startLocalReportServer } from "../src/server/local-server.js";

function createMinimalPeHeaderBuffer(): Buffer {
  const buf = Buffer.alloc(256, 0);
  // 'MZ'
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  // e_lfanew = 0x80
  buf.writeUInt32LE(0x80, 0x3c);
  // 'PE\0\0'
  buf[0x80] = 0x50;
  buf[0x81] = 0x45;
  buf[0x82] = 0x00;
  buf[0x83] = 0x00;
  return buf;
}

test("Windows LPM route resolver accurately handles /1 WinTUN split-routes, multi-0.0.0.0/0 metrics, and /32 direct bypasses", () => {
  // 场景 A：存在 3 条 0.0.0.0/0 默认路由 + Clash Meta WinTUN 使用 0.0.0.0/1 + 128.0.0.0/1 劫持全局，同时存在某特定 IP /32 直连排除路由
  const routes: WinRouteEntry[] = [
    {
      destinationPrefix: "0.0.0.0/0",
      nextHop: "192.168.1.1",
      interfaceIndex: 12,
      interfaceAlias: "WLAN",
      routeMetric: 25,
      interfaceMetric: 35,
      connected: true,
    },
    {
      destinationPrefix: "0.0.0.0/0",
      nextHop: "10.66.66.1",
      interfaceIndex: 22,
      interfaceAlias: "wg-tunnel",
      routeMetric: 256,
      interfaceMetric: 5,
      connected: true,
    },
    {
      destinationPrefix: "0.0.0.0/0",
      nextHop: "192.168.50.1",
      interfaceIndex: 9,
      interfaceAlias: "Ethernet",
      routeMetric: 256,
      interfaceMetric: 25,
      connected: false, // 拔线未连接网卡必须被忽略
    },
    {
      destinationPrefix: "0.0.0.0/1",
      nextHop: "198.18.0.2",
      interfaceIndex: 31,
      interfaceAlias: "Meta",
      routeMetric: 0,
      interfaceMetric: 5,
      connected: true,
    },
    {
      destinationPrefix: "128.0.0.0/1",
      nextHop: "198.18.0.2",
      interfaceIndex: 31,
      interfaceAlias: "Meta",
      routeMetric: 0,
      interfaceMetric: 5,
      connected: true,
    },
    {
      // 模拟某风控 IP 被错误写入直连路由表绕过 TUN
      destinationPrefix: "203.0.113.55/32",
      nextHop: "192.168.1.1",
      interfaceIndex: 12,
      interfaceAlias: "WLAN",
      routeMetric: 1,
      interfaceMetric: 35,
      connected: true,
    },
  ];

  // 1.1.1.1 命中 0.0.0.0/1 -> Meta
  const r1 = resolveWindowsRouteForIpv4(routes, "1.1.1.1");
  assert.ok(r1);
  assert.equal(r1.interfaceAlias, "Meta");
  assert.equal(r1.prefixLen, 1);

  // 198.18.0.45 命中 128.0.0.0/1 -> Meta
  const r2 = resolveWindowsRouteForIpv4(routes, "198.18.0.45");
  assert.ok(r2);
  assert.equal(r2.interfaceAlias, "Meta");

  // 203.0.113.55 命中更具体的 /32 绕过路由 -> WLAN（精准抓获逐域名/IP 绕过！）
  const rBypass = resolveWindowsRouteForIpv4(routes, "203.0.113.55");
  assert.ok(rBypass);
  assert.equal(rBypass.interfaceAlias, "WLAN");
  assert.equal(rBypass.prefixLen, 32);

  // 场景 B：关闭 Meta TUN 后，3 条 0.0.0.0/0 中按 RouteMetric+InterfaceMetric 选出 WLAN (60 < 261)
  const routesNoTun = routes.filter((r) => r.interfaceAlias !== "Meta");
  const rPhysical = resolveWindowsRouteForIpv4(routesNoTun, "1.1.1.1");
  assert.ok(rPhysical);
  assert.equal(rPhysical.interfaceAlias, "WLAN");
  assert.equal(rPhysical.nextHop, "192.168.1.1");
});

test("parseRoutePrintIpv4 fallback accurately parses Windows route print -4 output", () => {
  const sampleRoutePrint = `
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.3.1    192.168.3.18     35
          0.0.0.0        128.0.0.0         On-link       198.18.0.1      5
        128.0.0.0        128.0.0.0         On-link       198.18.0.1      5
===========================================================================
`;
  const aliasMap = new Map<string, string>([
    ["192.168.3.18", "WLAN"],
    ["198.18.0.1", "Mihomo"],
  ]);
  const parsed = parseRoutePrintIpv4(sampleRoutePrint, aliasMap);
  assert.equal(parsed.length, 3);
  const resolved = resolveWindowsRouteForIpv4(parsed, "1.1.1.1");
  assert.ok(resolved);
  assert.equal(resolved.interfaceAlias, "Mihomo");
});

test("classifyWindowsNetworkAdapters distinguishes proxy TUN vs WSL/Hyper-V/Tailscale and extracts carrier IPv6", () => {
  const adapters = [
    { interfaceIndex: 10, name: "WLAN", description: "Intel(R) Wi-Fi 6E AX211", status: "Up" },
    { interfaceIndex: 20, name: "Meta", description: "Meta Tunnel", status: "Up" },
    { interfaceIndex: 30, name: "Tailscale", description: "Tailscale Tunnel", status: "Up" },
    { interfaceIndex: 40, name: "vEthernet (WSL)", description: "Hyper-V Virtual Ethernet Adapter", status: "Up" },
  ];

  const osIfaces: NodeJS.Dict<NetworkInterfaceInfo[]> = {
    WLAN: [
      { address: "192.168.1.25", netmask: "255.255.255.0", family: "IPv4", mac: "00:11:22:33:44:55", internal: false, cidr: "192.168.1.25/24" },
      { address: "240e:3b7:1234:5678::88", netmask: "ffff:ffff:ffff:ffff::", family: "IPv6", mac: "00:11:22:33:44:55", internal: false, cidr: "240e:3b7:1234:5678::88/64", scopeid: 0 },
    ],
    Meta: [
      { address: "198.18.0.1", netmask: "255.254.0.0", family: "IPv4", mac: "00:00:00:00:00:00", internal: false, cidr: "198.18.0.1/15" },
      { address: "fdfe:dcba:9876::1", netmask: "ffff:ffff:ffff:ffff::", family: "IPv6", mac: "00:00:00:00:00:00", internal: false, cidr: "fdfe:dcba:9876::1/64", scopeid: 0 },
    ],
    Tailscale: [
      { address: "100.101.102.103", netmask: "255.192.0.0", family: "IPv4", mac: "00:00:00:00:00:00", internal: false, cidr: "100.101.102.103/10" },
    ],
    "vEthernet (WSL)": [
      { address: "172.24.16.1", netmask: "255.255.240.0", family: "IPv4", mac: "00:15:5d:00:01:02", internal: false, cidr: "172.24.16.1/20" },
    ],
  };

  const res = classifyWindowsNetworkAdapters(adapters, osIfaces);
  assert.deepEqual(res.activeTunAliases, ["Meta"]);
  assert.equal(res.publicIpv6Interfaces.length, 1);
  assert.equal(res.publicIpv6Interfaces[0].iface, "WLAN");
  assert.equal(res.publicIpv6Interfaces[0].isMainlandCarrier, true);
});

test("parseWinInetAndWinHttpProxy, normalizeWindowsTimezone, mapWindowsProgIdToBrowser, and extractListeningLoopbackPortsWin", () => {
  // 1. 单一 host:port 格式
  const p1 = parseWinInetAndWinHttpProxy({ proxyEnable: 1, proxyServer: "127.0.0.1:7897" });
  assert.equal(p1.httpEnabled, true);
  assert.equal(p1.httpsEnabled, true);
  assert.equal(p1.proxyHost, "127.0.0.1");
  assert.equal(p1.proxyPort, 7897);

  // 2. 分协议 http=...;https=...;socks=... 格式
  const p2 = parseWinInetAndWinHttpProxy({
    proxyEnable: 1,
    proxyServer: "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808",
  });
  assert.equal(p2.httpEnabled, true);
  assert.equal(p2.httpsEnabled, true);
  assert.equal(p2.socksEnabled, true);
  assert.equal(p2.proxyPort, 10809);

  // 3. ProxyEnable=0 但有 PAC 本地端口
  const pPac = parseWinInetAndWinHttpProxy({
    proxyEnable: 0,
    proxyServer: "127.0.0.1:7890",
    autoConfigUrl: "http://127.0.0.1:7899/pac?t=123",
  });
  assert.equal(pPac.httpEnabled, true);
  assert.equal(pPac.proxyPort, 7899);

  // 4. WinHTTP 兜底
  const pWinHttp = parseWinInetAndWinHttpProxy(
    { proxyEnable: 0 },
    "Current WinHTTP proxy settings:\n     Proxy Server(s) :  127.0.0.1:7890\n    Bypass List     :  (none)"
  );
  assert.equal(pWinHttp.httpEnabled, true);
  assert.equal(pWinHttp.proxyPort, 7890);

  // 5. Windows China Standard Time 与 Taipei Standard Time 区分
  const tzCn = normalizeWindowsTimezone("China Standard Time", "Asia/Shanghai");
  assert.equal(tzCn.isMainlandTimezone, true);
  assert.match(tzCn.systemTimezone, /Asia\/Shanghai/);

  const tzTw = normalizeWindowsTimezone("Taipei Standard Time", "Asia/Taipei");
  assert.equal(tzTw.isMainlandTimezone, false);
  assert.equal(tzTw.systemTimezone, "Asia/Taipei");

  // 6. 默认浏览器 ProgId 与双栈 netstat 端口提取
  assert.equal(mapWindowsProgIdToBrowser("MSEdgeHTM"), "Microsoft Edge");
  assert.equal(mapWindowsProgIdToBrowser("ChromeHTML"), "Google Chrome");
  assert.equal(mapWindowsProgIdToBrowser("BraveHTML"), "Brave Browser");

  const ports = extractListeningLoopbackPortsWin(
    [
      "  TCP    127.0.0.1:7897         0.0.0.0:0              LISTENING",
      "  TCP    [::1]:10808            [::]:0                 LISTENING",
      "  TCP    0.0.0.0:7890           0.0.0.0:0              LISTENING",
      "  TCP    192.168.1.5:54321      1.1.1.1:443            ESTABLISHED",
    ].join("\r\n")
  );
  assert.deepEqual(ports.sort((a, b) => a - b), [7890, 7897, 10808]);

  // 7. Windows 路径脱敏兼容反斜杠与正斜杠
  assert.equal(sanitizePath("C:\\Users\\Administrator\\AppData\\Local\\AnthropicClaude\\claude.exe"), "~\\AppData\\Local\\AnthropicClaude\\claude.exe");
  assert.equal(sanitizePath("C:/Users/Administrator/.claude/settings.json"), "~/.claude/settings.json");
  assert.equal(parseWslConfigMode("[wsl2]\nnetworkingMode=mirrored\n"), "mirrored");
  assert.equal(parseWslConfigMode("[wsl2]\nmemory=8GB\n"), "nat");
});

test("inspectWindowsCliBinaryKind & verifyAnthropicAuthenticode accurately classify PE, .cmd Node wrapper, stub, and Volta shim", () => {
  const dir = mkdtempSync(join(tmpdir(), "cc-win-bin-"));
  try {
    const pkgBinDir = join(dir, "node_modules/@anthropic-ai/claude-code/bin");
    mkdirSync(pkgBinDir, { recursive: true });

    // 1. 原生 Windows PE claude.exe + npm .cmd 包装转发原生 PE
    const nativePePath = join(pkgBinDir, "claude.exe");
    writeFileSync(nativePePath, createMinimalPeHeaderBuffer());
    assert.equal(hasWindowsPeMagic(nativePePath), true);

    const npmNativeCmd = join(dir, "claude.cmd");
    writeFileSync(
      npmNativeCmd,
      `@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\bin\\claude.exe" %*\r\n`,
      "utf8"
    );
    const resNative = inspectWindowsCliBinaryKind(npmNativeCmd);
    assert.equal(resNative.classification, "native-pe");
    assert.equal(resNative.isPe, true);
    assert.equal(resNative.isNodeScript, false);
    assert.equal(resNative.viaWrapper, true);
    assert.ok(resNative.resolvedBinaryPath.endsWith("claude.exe"));

    // 2. 旧版 npm .cmd 调用 node.exe 运行 cli.js
    const legacyJs = join(pkgBinDir, "cli.js");
    writeFileSync(legacyJs, "#!/usr/bin/env node\nconsole.log('old');\n", "utf8");
    const npmNodeCmd = join(dir, "claude-legacy.cmd");
    writeFileSync(
      npmNodeCmd,
      `@ECHO off\r\nIF EXIST "%~dp0\\node.exe" (\r\n  SET "_prog=%~dp0\\node.exe"\r\n) ELSE (\r\n  SET "_prog=node"\r\n)\r\n"%_prog%" "%~dp0\\node_modules\\@anthropic-ai\\claude-code\\bin\\cli.js" %*\r\n`,
      "utf8"
    );
    const resNode = inspectWindowsCliBinaryKind(npmNodeCmd);
    assert.equal(resNode.classification, "node-script");
    assert.equal(resNode.isNodeScript, true);
    assert.equal(resNode.isPe, false);

    // 3. postinstall 被拦截残留的桩脚本
    const stubCmd = join(dir, "claude-stub.cmd");
    writeFileSync(stubCmd, `@echo Error: claude native binary not installed.\r\n@exit /b 1\r\n`, "utf8");
    assert.equal(inspectWindowsCliBinaryKind(stubCmd).classification, "uninstalled-stub");

    // 4. Scoop / fnm 动态垫片
    const scoopShim = join(dir, "claude-scoop.cmd");
    writeFileSync(scoopShim, `@rem scoop shim\r\n@scoop exec claude %*\r\n`, "utf8");
    assert.equal(inspectWindowsCliBinaryKind(scoopShim).classification, "unknown-shim");

    // 5. Authenticode 签名校验区分 Anthropic 官方签名 vs Volta 二进制垫片 vs 未签名
    assert.equal(
      verifyAnthropicAuthenticode({
        path: nativePePath,
        status: "Valid",
        subject: 'CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US',
      }).signedByAnthropic,
      true
    );
    assert.equal(
      verifyAnthropicAuthenticode({
        path: "C:\\Users\\demo\\AppData\\Local\\Volta\\bin\\claude.exe",
        status: "NotSigned",
        subject: "",
      }).signedByAnthropic,
      false
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("evaluateWindowsFirewallCoverage catches disabled profiles, Squirrel stub-only/macro traps, and recognizes SimpleWall", () => {
  const targets = [
    "C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-0.9.2\\claude.exe",
    "C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\Update.exe",
    "C:\\Users\\demo\\.local\\bin\\claude.exe",
  ];

  // 1. 防火墙全关（真机常见关闭场景）：即使有规则也不应判为 covered
  const disabledEval = evaluateWindowsFirewallCoverage({
    profiles: [
      { name: "Domain", enabled: false },
      { name: "Private", enabled: false },
      { name: "Public", enabled: false },
    ],
    outboundRules: [
      {
        name: "BlockClaude",
        displayName: "Block Claude",
        enabled: true,
        direction: "Outbound",
        action: "Block",
        program: targets[0],
        remoteAddress: "Any",
      },
    ],
    targetBinaryPaths: targets,
    simpleWallRunning: false,
    thirdPartyFirewalls: [],
  });
  assert.equal(disabledEval.windowsFirewallEnabled, false);
  assert.equal(disabledEval.coveredPaths.size, 0);

  // 2. 防火墙开启，但误用了未展开的 %LOCALAPPDATA% 宏且只锁了外层 AnthropicClaude\claude.exe 启动壳
  const trapEval = evaluateWindowsFirewallCoverage({
    profiles: [
      { name: "Domain", enabled: true, defaultOutboundAction: "Allow" },
      { name: "Private", enabled: true, defaultOutboundAction: "Allow" },
      { name: "Public", enabled: true, defaultOutboundAction: "Allow" },
    ],
    outboundRules: [
      {
        name: "BadMacroRule",
        displayName: "Claude Macro Trap",
        enabled: true,
        direction: "Outbound",
        action: "Block",
        program: "%LOCALAPPDATA%\\AnthropicClaude\\claude.exe",
        remoteAddress: "Any",
      },
      {
        name: "StubOnlyRule",
        displayName: "Claude Root Stub",
        enabled: true,
        direction: "Outbound",
        action: "Block",
        program: "C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\claude.exe",
        remoteAddress: "Any",
      },
    ],
    targetBinaryPaths: targets,
    simpleWallRunning: false,
    thirdPartyFirewalls: [],
  });
  assert.equal(trapEval.windowsFirewallEnabled, true);
  assert.equal(trapEval.coveredPaths.size, 0);
  assert.equal(trapEval.stubOnlyOrMacroRules.length, 2);

  // 3. SimpleWall 白名单默认阻断模式：全部未放行目标自动纳入 WFP 保护
  const swXml = `<root><apps><item path="C:\\Program Files\\Mozilla Firefox\\firefox.exe" is_enabled="true" /></apps></root>`;
  assert.equal(parseSimpleWallXml(swXml).activeDefaultBlockMode, true);
  const swEval = evaluateWindowsFirewallCoverage({
    profiles: [{ name: "Public", enabled: false }],
    outboundRules: [],
    targetBinaryPaths: targets,
    simpleWallRunning: true,
    simpleWallXml: swXml,
    thirdPartyFirewalls: [],
  });
  assert.equal(swEval.coveredPaths.size, 3);
  assert.equal(swEval.firewallBackend, "SimpleWall (WFP)");
});

test("End-to-end Windows (win32) audit, TUN adapter named 'Meta', S+ Kill-Switch Drill, and Windows-native remediation copy", async () => {
  let tunOn = true;
  const mockUsIp = "198.51.100.77";

  const winMockAdapter: PlatformAdapter = {
    platform: "win32",
    async getNetworkSnapshot() {
      return {
        activeUtunInterfaces: tunOn ? ["Meta"] : [],
        defaultRouteInterface: tunOn ? "Meta" : "WLAN",
        defaultGatewayIp: tunOn ? "198.18.0.2" : "192.168.1.1",
        defaultGatewayMasked: tunOn ? "198.18.*.* (Fake-IP)" : "192.168.*.*",
        dnsServers: tunOn ? ["198.18.0.2"] : ["223.5.5.5"],
        dnsServersMasked: tunOn ? ["198.18.*.* (Fake-IP)"] : ["223.5.*.*"],
        tailscaleMagicDns: false,
        icloudPrivateRelaySuspected: false,
        competingVpns: [],
        systemProxy: {
          httpEnabled: true,
          httpsEnabled: true,
          socksEnabled: false,
          proxyHost: "127.0.0.1",
          proxyPort: 7897,
        },
        publicIpv6Interfaces: [],
      };
    },
    async probePublicExits(_netSnap, options: AuditOptions) {
      const h = hashIpForComparison(mockUsIp, options.sessionSalt);
      const exit = {
        source: "cloudflare-1.1.1.1",
        ipMasked: maskIp(mockUsIp),
        ipRawForLocalToggle: mockUsIp,
        countryCode: "US",
        countryName: REGION_NAMES.US,
        asn: "AS7922",
        org: "Comcast Cable",
        asnType: "isp" as const,
        isSupportedRegion: true,
        isRestrictedRegion: false,
        viaMode: "direct-socket-noproxy" as const,
        latencyMs: 138,
      };
      return {
        cliExitIpHash: h,
        primaryExit: exit,
        systemProxyExit: { ...exit, source: "127.0.0.1:7897", viaMode: "system-proxy" },
      };
    },
    async probeDomainMatrix(targets, _proxyAudit, primaryExit) {
      return targets.map((t) => ({
        host: t.host,
        category: t.category,
        officialAnthropic: t.officialAnthropic,
        label: t.label,
        riskNote: t.riskNote,
        resolvedIps: [],
        maskedResolvedIps: [t.category === "raw_ip" ? "1.1.1.1" : "198.18.*.* (Fake-IP)"],
        isFakeIp: t.category !== "raw_ip",
        hasIpv6Resolution: false,
        routeInterface: "Meta",
        isTunRouted: true,
        staticRuleDecision: "proxy",
        edgeExitIpMasked: primaryExit?.ipMasked,
        edgeCountry: "US",
        probeMode: "local-zero-packet",
        status: "pass",
        statusReason: { zh: "经 Meta 接管 (Fake-IP 命中)", en: "Routed via Meta" },
      }));
    },
    async auditProxyConfigSafely() {
      return {
        detectedClients: ["Clash Verge Rev (Mihomo)"],
        configInspected: true,
        mode: "rule",
        tunEnabled: true,
        localListenerPorts: [7897],
        claudeTargetGroups: ["Claude-Static"],
        autoFallbackRiskGroups: [],
        manualSelectCautionGroups: [],
        hasDirectInProxyGroups: false,
        hasRestrictedRegionInGroups: false,
        hasStealthDomainDirectRule: false,
        finalMatchIsDirect: false,
        ruleCount: 120,
      };
    },
    async scanBinariesAndFirewall() {
      return {
        binaries: [
          {
            id: "win-desktop-main",
            name: "Claude Desktop 主进程 (app-0.9.2)",
            displayPath: "~\\AppData\\Local\\AnthropicClaude\\app-0.9.2\\claude.exe",
            kind: "desktop-main",
            exists: true,
            signedByAnthropic: true,
            firewallCovered: true,
            riskLevel: "pass",
            note: { zh: "已由 SimpleWall 锁定", en: "Locked by SimpleWall" },
          },
          {
            id: "win-cli-native",
            name: "全局终端 claude (官方原生 PE 二进制)",
            displayPath: "~\\.local\\bin\\claude.exe",
            kind: "global-cli-native",
            exists: true,
            signedByAnthropic: true,
            firewallCovered: true,
            riskLevel: "pass",
            note: { zh: "已由 SimpleWall 锁定", en: "Locked by SimpleWall" },
          },
        ],
        firewall: {
          luluInstalled: true,
          luluActive: true,
          luluCoveredRuleCount: 2,
          luluCidrMisconfiguredRules: [],
          claudeAppFullyLocked: true,
          claudeCliLocked: true,
          littleSnitchDetected: false,
          pfDeadlockRiskDetected: false,
          pfDeadlockFiles: [],
          pfDeadlockResidualFiles: [],
          bootRaceRisk: false,
          firewallBackend: "SimpleWall (WFP)",
          windowsFirewallEnabled: true,
          wslDetected: true,
          wslNetworkingMode: "nat",
        },
      };
    },
    async inspectEnvironmentHygiene() {
      return {
        systemTimezone: "Asia/Taipei",
        isMainlandTimezone: false,
        systemLocale: "zh-CN",
        defaultBrowser: "Microsoft Edge",
        hasAnthropicBaseUrl: false,
        anthropicBaseUrlIsCustomThirdParty: false,
        settingsHasCustomBaseUrl: false,
        proxyEnvVarsPresent: [],
        proxyEnvConflictsWithSystem: false,
        dedicatedLoopbackProxyPorts: [],
        deadLoopbackProxyPorts: [],
        riskyReverseProxies: [],
        mcpServerCount: 2,
        mcpCommands: ["npx.cmd", "uvx.exe"],
        suspiciousSettingsEnvKeys: [],
      };
    },
    async runKillSwitchProbe(salt) {
      return {
        tunActive: tunOn,
        blocked: false,
        latencyMs: 32,
        leakedIpMasked: "203.0.*.*",
        leakedIpHash: salt ? hashIpForComparison("203.0.113.9", salt) : undefined,
        leakedCountry: "CN",
      };
    },
  };

  // 1. 验证 Windows 下名称为 'Meta' 的 TUN 接口被正确识别为 host-tun 接管（不误报 tun-disabled 红线！）
  const netSnap = await winMockAdapter.getNetworkSnapshot();
  assert.equal(isHostTunHijackingDefaultRoute(netSnap), true);
  const topo = resolveProxyTopology({
    preference: "auto",
    netSnap,
    proxyAudit: await winMockAdapter.auditProxyConfigSafely({ sessionSalt: "s1" }),
  });
  assert.equal(topo.resolvedTopology, "host-tun");

  const { report, sessionSalt } = await runFullAudit({ customAdapter: winMockAdapter });
  assert.equal(report.platform, "win32");
  assert.equal(report.redlineTriggered, false);
  assert.equal(report.finalScore, 100);
  assert.equal(report.grade, "A+");

  const m2 = report.modules.find((m) => m.id === "network_stack")!;
  assert.ok(m2.findings.some((f) => f.id === "tun-active"));
  const m4 = report.modules.find((m) => m.id === "app_footprint")!;
  const lockedFinding = m4.findings.find((f) => f.id === "firewall-all-locked")!;
  assert.match(lockedFinding.title.zh, /SimpleWall/);
  assert.ok(m4.findings.some((f) => f.id === "wsl-nat-split-note"));

  // 2. 验证本地交互服务 /api/net-status 与 /api/drill 在 Windows 下升级为 S+ (SimpleWall 文案而非 LuLu)
  const srv = await startLocalReportServer(report, winMockAdapter, sessionSalt);
  try {
    const st1 = await fetch(`http://127.0.0.1:${srv.port}/api/net-status`, {
      headers: { "x-audit-token": srv.token },
    }).then((r) => r.json() as Promise<{ tunActive: boolean }>);
    assert.equal(st1.tunActive, true);

    // 模拟用户手动关闭 Meta TUN 后点击演练按钮
    tunOn = false;
    const drillRes = await fetch(`http://127.0.0.1:${srv.port}/api/drill`, {
      method: "POST",
      headers: { "x-audit-token": srv.token, "content-type": "application/json" },
      body: "{}",
    }).then((r) => r.json() as Promise<typeof report>);

    assert.equal(drillRes.grade, "S+");
    assert.equal(drillRes.killSwitchVerifiedBadge, true);
    assert.equal(drillRes.killSwitchDrill.verdict, "app_firewall_locked");
    assert.match(drillRes.killSwitchDrill.verdictDetail.zh, /SimpleWall/);
  } finally {
    await srv.close();
  }

  // 3. 验证当 Windows 防火墙全关且存在 Squirrel 壳误配时，evaluateAuditScores 准确扣分并给出 Windows 原生排雷指引
  const badWinScore = evaluateAuditScores({
    platform: "win32",
    resolvedTopology: "host-tun",
    netSnap: {
      ...netSnap,
      publicIpv6Interfaces: [{ iface: "WLAN", addressMasked: "240e:3b7:*:*::*", isMainlandCarrier: true }],
    },
    primaryExit: report.primaryExit,
    domainMatrix: report.domainMatrix,
    binaries: report.binaries.map((b) => ({ ...b, firewallCovered: false })),
    proxyAudit: report.proxyAudit,
    firewallAudit: {
      ...report.firewallAudit,
      claudeAppFullyLocked: false,
      claudeCliLocked: false,
      windowsFirewallEnabled: false,
      windowsLauncherStubOnlyRules: ["ClaudeStubRule (仅锁外层启动壳)"],
    },
    envSnap: report.environmentSummary as never,
    browserSync: report.browserSync,
    killSwitchDrill: report.killSwitchDrill,
  });
  const badM2 = badWinScore.modules.find((m) => m.id === "network_stack")!;
  const ipv6Finding = badM2.findings.find((f) => f.id === "ipv6-carrier-assigned")!;
  assert.match(ipv6Finding.remediation.zh, /ncpa\.cpl/);

  const badM4 = badWinScore.modules.find((m) => m.id === "app_footprint")!;
  assert.ok(badM4.findings.some((f) => f.id === "win-defender-firewall-disabled"));
  assert.ok(badM4.findings.some((f) => f.id === "win-firewall-stub-only"));
});

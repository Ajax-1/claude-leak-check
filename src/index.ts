export { BRAND, type BrandConfig } from "./config/brand.js";
export { DOMAIN_MATRIX, RESTRICTED_REGIONS, REGION_NAMES } from "./core/domains.js";
export {
  isHostTunHijackingDefaultRoute,
  runFullAudit,
  resolveProxyTopology,
  stripLocalToggleRawFields,
  type RunAuditConfig,
} from "./core/engine.js";
export {
  maskIp,
  sanitizePath,
  scrubFreeText,
  parseClashYamlMetadataSafely,
} from "./core/privacy.js";
export {
  inspectClaudeSettingsAndProxyEnv,
  type SettingsAndProxyEnvInput,
  type SettingsAndProxyEnvResult,
} from "./core/settings-env-inspector.js";
export { evaluateAuditScores } from "./core/scorer.js";
export {
  classifyAsnOrg,
  extractListeningLoopbackPortsMac,
  inspectCliBinaryKind,
  verifyAnthropicCodesignOutput,
  type CliBinaryClassification,
  type CliBinaryInspection,
} from "./platforms/darwin.js";
export {
  parseAppleXmlPlist,
  unarchiveNsKeyedPlist,
  parseLuluRules,
  parseLuluRulesJson,
  hasMacosPfDeadlockPattern,
  extractLaunchDaemonLabelAndScripts,
  isLaunchDaemonActive,
} from "./platforms/lulu-parser.js";
export {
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
  type AuthenticodeRecord,
  type WinAdapterEntry,
  type WinCliBinaryClassification,
  type WinCliBinaryInspection,
  type WinFirewallProfileEntry,
  type WinFirewallRuleEntry,
  type WinRouteEntry,
} from "./platforms/win32-parser.js";
export { startLocalReportServer, type LocalServerHandle } from "./server/local-server.js";
export { renderReportHtml } from "./ui/render-html.js";
export { formatMarkdownReport, formatTerminalSummary } from "./ui/format-terminal.js";
export type * from "./types/report.js";

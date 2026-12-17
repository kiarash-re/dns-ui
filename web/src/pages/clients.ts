import { $, busy, bytes, clock, closeModals, confirmBox, copyText, dateTime, del, esc, fail, flag, fmt, get, icon, isSuperadmin, openModal, patch, post, put, start, status as appStatus, toast } from '../common';
import { getLang, t, type Lang } from '../i18n';

interface Group { id: number; name: string }
interface Template {
  id: number; name: string; limit_gb: number; speed_mbps: number; duration_days: number;
  reset: string; all_groups: boolean; group_ids: number[]; max_devices: number; on_hold_default: boolean;
}
interface NextPlan {
  template_id?: number; limit_gb: number; speed_mbps: number; duration_days: number;
  reset: string; all_groups: boolean; group_ids: number[]; max_devices: number;
}
interface Client {
  id: number; name: string; enabled: boolean; status?: string; effective_status?: string;
  on_hold_days?: number; next_plan?: NextPlan | null;
  ips: string[]; ccs: string[]; auth_ip?: string; all_groups: boolean; groups: number[];
  limit_gb: number; speed_mbps: number; reset: string; expires: string; used_bytes: number;
  blocked: boolean; throttled: boolean; max_devices?: number; active_devices?: number;
}
interface ClientPage { items: Client[]; total: number }

interface ExactIPEntry {
  ip: string;
  cc: string;
  fromAuth?: boolean;
}

interface ClientDiagScope {
  client?: string;
  domain?: string;
  group_id?: number;
  node_id?: number;
  layer?: number;
}

interface ClientDiagTimestamps {
  window_start?: number;
  window_end?: number;
  first_dns_ts?: number;
  last_dns_ts?: number;
  first_conn_ts?: number;
  last_conn_ts?: number;
}

interface ClientDiagCoverage {
  active_l7?: string;
  log_ingestion?: string;
  node_telemetry?: string;
  settled?: boolean;
  gaps?: string[];
}

interface ClientDiagRecommendation {
  action?: string;
  reason?: string;
  folded_pattern?: string;
  observation_only?: boolean;
}

interface ClientDiagDomain {
  domain: string;
  layer?: string;
  scope?: ClientDiagScope;
  folded_pattern?: string;
  category?: string;
  status?: string;
  group_id?: number;
  group_name?: string;
  node_id?: number;
  node_name?: string;
  dns_queries?: number;
  last_dns_ts?: number;
  l7_conns?: number;
  l7_failed?: number;
  l7_active_conns?: number;
  l4_conns?: number;
  bytes_up?: number;
  bytes_down?: number;
  cdn_suspect?: boolean;
  probe_status?: string;
  confidence?: string;
  coverage?: ClientDiagCoverage;
  timestamps?: ClientDiagTimestamps;
  recommendation?: ClientDiagRecommendation | string;
  note?: string;
}

interface ClientDiagNodeCoverage {
  node_id?: number;
  node_name?: string;
  local?: boolean;
  active_l7_status?: string;
  active_error?: string;
  poll_status?: string;
  poll_error?: string;
}

interface ClientDiagLogCoverage {
  state?: string;
  dropped?: number;
  dropped_queue?: number;
  dropped_write?: number;
  queue_len?: number;
  queue_cap?: number;
}

interface ClientDiagReportCoverage {
  complete?: boolean;
  nodes_queried?: number;
  nodes_succeeded?: number;
  nodes_failed?: number;
  nodes_skipped?: number;
  log_ingestion?: ClientDiagLogCoverage;
  nodes?: ClientDiagNodeCoverage[];
  gaps?: string[];
}

interface ClientDiagSummary {
  total?: number;
  l7_ok?: number;
  l7_active?: number;
  l7_failed?: number;
  l7_no_conn?: number;
  l4?: number;
  direct?: number;
  incomplete_data?: number;
  inconclusive?: number;
}

interface ClientDiagReport {
  client?: string;
  client_name?: string;
  window_minutes?: number;
  since?: number;
  checked_at?: number;
  observation_only?: boolean;
  incomplete_nodes?: string[];
  coverage?: ClientDiagReportCoverage;
  summary?: ClientDiagSummary;
  domains?: ClientDiagDomain[];
}

type DiagFilter = 'all' | 'errors' | 'incomplete' | 'routed' | 'direct';

function isValidIPv4(s: string): boolean {
  const parts = s.split('.');
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(p)) return false;
    if (Number(p) > 255) return false;
  }
  return true;
}

function isValidIPv6(s: string): boolean {
  if (!s.includes(':') || s.includes(':::')) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const parsePart = (part: string, allowIPv4Tail: boolean): number => {
    if (!part) return 0;
    const segs = part.split(':');
    let count = 0;
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (!seg) return -1;
      if (allowIPv4Tail && i === segs.length - 1 && seg.includes('.')) {
        if (!isValidIPv4(seg)) return -1;
        count += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return -1;
        count += 1;
      }
    }
    return count;
  };
  if (halves.length === 1) return parsePart(halves[0], true) === 8;
  const left = parsePart(halves[0], false);
  const right = parsePart(halves[1], true);
  return left >= 0 && right >= 0 && left + right < 8;
}

function isExactIP(raw: string): boolean {
  const s = raw.trim();
  if (!s || /[\s/%[\]]/.test(s)) return false;
  return isValidIPv4(s) || isValidIPv6(s);
}

function extractClientIPs(c: Client): { exact: ExactIPEntry[]; nonExact: string[] } {
  const exact: ExactIPEntry[] = [];
  const nonExact: string[] = [];
  const seen = new Set<string>();
  const ips = Array.isArray(c.ips) ? c.ips : [];
  const ccs = Array.isArray(c.ccs) ? c.ccs : [];
  for (let i = 0; i < ips.length; i++) {
    const raw = String(ips[i] || '').trim();
    if (!raw) continue;
    if (isExactIP(raw)) {
      const key = raw.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        exact.push({ ip: raw, cc: ccs[i] || '' });
      }
    } else if (!nonExact.includes(raw)) {
      nonExact.push(raw);
    }
  }
  const auth = String(c.auth_ip || '').trim();
  if (auth && isExactIP(auth) && !seen.has(auth.toLowerCase())) {
    seen.add(auth.toLowerCase());
    exact.push({ ip: auth, cc: '', fromAuth: true });
  }
  return { exact, nonExact };
}

function toMs(ts?: number): number {
  if (!ts || !Number.isFinite(ts)) return 0;
  return ts < 1e12 ? ts * 1000 : ts;
}

interface DiagCopy {
  triggerTitle: string;
  triggerAria: (name: string) => string;
  eyebrow: string;
  subtitle: string;
  refresh: string;
  close: string;
  retry: string;
  actualAccess: string;
  whitelistEnforced: string;
  publicModeBypass: string;
  publicModeNote: string;
  statusLabel: string;
  groupsLabel: string;
  usageLabel: string;
  afterLimitLabel: string;
  expiresLabel: string;
  devicesLabel: string;
  rangesLabel: string;
  allGroups: string;
  noGroups: string;
  noGroupsWarn: string;
  never: string;
  unlimited: string;
  stoppedAtLimit: string;
  accessActive: string;
  accessDisabled: string;
  accessOnHold: (days: number) => string;
  accessExpired: (date: string) => string;
  accessBlocked: string;
  accessThrottled: (mbps: number) => string;
  recentEvidence: string;
  windowBadge: (mins: number) => string;
  selectedIPLabel: string;
  portalIPTag: string;
  noExactIPTitle: string;
  noExactIPDesc: string;
  rangesNotQueried: (ranges: string) => string;
  resolverCaveat: string;
  loading: (ip: string) => string;
  fetchFailed: string;
  emptyEvidence: (ip: string, mins: number) => string;
  emptyFiltered: string;
  incompleteTitle: string;
  incompleteNodesLabel: string;
  edgeNodesReported: (ok: number, queried: number) => string;
  edgeNodesFailed: (n: number) => string;
  edgeNodesSkipped: (n: number) => string;
  logIngestionLabel: string;
  logDropped: (n: number) => string;
  logState: Record<string, string>;
  statDNS: string;
  statDomains: (n: number) => string;
  statRouted: string;
  statDirectSub: (n: number) => string;
  statErrors: string;
  statFailedConns: (n: number) => string;
  statIncomplete: string;
  statCoveragePartial: string;
  statCoverageComplete: string;
  filters: Record<DiagFilter, string>;
  dnsCell: string;
  routeCell: string;
  connsCell: string;
  routeNodeLabel: string;
  groupLabel: string;
  layerLabel: string;
  dnsQueriesCount: (n: number) => string;
  dnsCachedOnly: string;
  lastDNSLabel: string;
  connsDone: (n: number) => string;
  connsActive: (n: number) => string;
  connsActiveUnknown: string;
  connsFailed: (n: number) => string;
  connsL4: (n: number) => string;
  connsNone: string;
  confidenceLabel: string;
  confidence: Record<string, string>;
  category: Record<string, string>;
  gapsLabel: string;
  gaps: Record<string, string>;
  probeLabel: string;
  probe: Record<string, string>;
  recommendationLabel: string;
  recommendation: Record<string, string>;
  checkedAt: (ts: string) => string;
  observationOnly: string;
  unknown: string;
}

const CD_COPY: Record<Lang, DiagCopy> = {
  en: {
    triggerTitle: 'Troubleshoot client',
    triggerAria: name => 'Troubleshoot ' + name,
    eyebrow: 'Client troubleshooting',
    subtitle: 'Actual configured access and on-demand 10-minute evidence for one exact IP.',
    refresh: 'Refresh',
    close: 'Close',
    retry: 'Retry',
    actualAccess: 'Actual access',
    whitelistEnforced: 'Whitelist enforced',
    publicModeBypass: 'Public mode · client rules bypassed',
    publicModeNote: 'Public mode is active. Anyone can use the resolver; per-client allow/block status and limits are not enforced until whitelist mode is enabled.',
    statusLabel: 'Effective access',
    groupsLabel: 'DNS groups',
    usageLabel: 'Usage & limit',
    afterLimitLabel: 'After limit',
    expiresLabel: 'Expires',
    devicesLabel: 'Active devices',
    rangesLabel: 'Configured ranges',
    allGroups: 'All groups',
    noGroups: 'None',
    noGroupsWarn: 'No DNS groups are assigned to this client; routed groups will not apply.',
    never: 'Never',
    unlimited: 'Unlimited',
    stoppedAtLimit: 'Stop at limit',
    accessActive: 'Allowed',
    accessDisabled: 'Disabled (denied)',
    accessOnHold: d => d > 0 ? `On hold (${d}d waiting for first activity)` : 'On hold (waiting for first activity)',
    accessExpired: date => `Expired (${date})`,
    accessBlocked: 'Blocked at traffic limit',
    accessThrottled: mbps => `Throttled (${mbps} Mbps after limit)`,
    recentEvidence: 'Recent evidence',
    windowBadge: m => `Last ${m} min`,
    selectedIPLabel: 'Exact IP',
    portalIPTag: 'portal IP',
    noExactIPTitle: 'No exact IP available to query',
    noExactIPDesc: 'Recent diagnostics only run for a single exact IPv4 or IPv6 address. No request was sent.',
    rangesNotQueried: ranges => `Non-exact entries not queried: ${ranges}`,
    resolverCaveat: 'Observation only for the selected exact IP. Listed nodes are routed target/edge nodes from DNS and connection logs — not the responding DNS resolver.',
    loading: ip => `Loading last 10 min evidence for ${ip}…`,
    fetchFailed: 'Could not load recent client evidence',
    emptyEvidence: (ip, m) => `No recent DNS or connection evidence recorded for ${ip} in the last ${m} minutes.`,
    emptyFiltered: 'No domains match this filter.',
    incompleteTitle: 'Incomplete telemetry data',
    incompleteNodesLabel: 'Edge nodes with incomplete telemetry',
    edgeNodesReported: (ok, q) => `${ok}/${q} edge nodes reported`,
    edgeNodesFailed: n => `${n} failed`,
    edgeNodesSkipped: n => `${n} skipped`,
    logIngestionLabel: 'Log ingestion',
    logDropped: n => `${fmt(n)} dropped`,
    logState: { complete: 'Complete', degraded: 'Degraded', unknown: 'Unknown' },
    statDNS: 'DNS queries',
    statDomains: n => (n === 1 ? '1 domain' : `${fmt(n)} domains`),
    statRouted: 'Routed OK / L4',
    statDirectSub: n => `${fmt(n)} direct`,
    statErrors: 'Errors / no-conn',
    statFailedConns: n => `${fmt(n)} failed L7`,
    statIncomplete: 'Incomplete',
    statCoveragePartial: 'Partial telemetry',
    statCoverageComplete: 'Coverage complete',
    filters: { all: 'All', errors: 'Errors', incomplete: 'Incomplete', routed: 'Routed', direct: 'Direct' },
    dnsCell: 'DNS',
    routeCell: 'Route (target)',
    connsCell: 'Connections / Errors',
    routeNodeLabel: 'Route node',
    groupLabel: 'Group',
    layerLabel: 'Layer',
    dnsQueriesCount: n => (n === 1 ? '1 query' : `${fmt(n)} queries`),
    dnsCachedOnly: '0 in window (cached/prior DNS)',
    lastDNSLabel: 'Last',
    connsDone: n => `${fmt(n)} closed`,
    connsActive: n => `${fmt(n)} active`,
    connsActiveUnknown: 'active L7 unknown',
    connsFailed: n => `${fmt(n)} failed`,
    connsL4: n => `${fmt(n)} L4`,
    connsNone: 'None observed',
    confidenceLabel: 'Confidence',
    confidence: { high: 'High', medium: 'Medium', low: 'Low' },
    category: {
      l7_ok: 'L7 OK',
      l7_active: 'L7 Active',
      l7_failed: 'L7 Failed',
      l7_no_conn: 'L7 No conn',
      l4: 'L4 Routed',
      direct: 'Direct',
      incomplete_data: 'Incomplete data',
      inconclusive: 'Inconclusive',
    },
    gapsLabel: 'Coverage gaps',
    gaps: {
      log_telemetry_unknown: 'Log ingestion state unknown',
      log_events_dropped: 'Log events dropped',
      log_flush_backlog: 'Log flush backlog',
      log_ingestion_degraded: 'Log ingestion degraded',
      unknown_node_id: 'Unknown route node ID',
      active_l7_failed: 'Active L7 snapshot failed',
      active_l7_unavailable: 'Active L7 telemetry unavailable',
      active_l7_skipped: 'Active L7 fanout cap skipped node',
      active_l7_missing: 'Active L7 snapshot missing',
      node_telemetry_unknown: 'Edge node telemetry unknown',
      node_unknown: 'Edge node metadata missing',
      remote_poll_stale: 'Remote edge poll stale',
      remote_poll_failed: 'Remote edge poll failed',
      remote_poll_unknown: 'Remote edge poll unknown',
      dns_unsettled: 'Recent DNS still settling',
      awaiting_remote_poll: 'Awaiting remote edge poll',
      awaiting_log_commit: 'Awaiting log commit',
      unscoped_conn_ambiguity: 'Ambiguous connection scope',
      unknown_l7_outcome: 'Unknown L7 outcome',
    },
    probeLabel: 'Cached probe',
    probe: {
      open: 'Open',
      degraded_direct: 'Degraded direct',
      sanctioned: 'Sanctioned',
      filtered: 'Filtered',
      non_http: 'Non-HTTP',
      inconclusive: 'Inconclusive',
    },
    recommendationLabel: 'Observation note',
    recommendation: {
      none: 'No action suggested',
      observe: 'Continue observing',
      inspect_node: 'Inspect target edge node',
      inspect_logs: 'Inspect log ingestion',
      inspect_l7_failure: 'Inspect L7 connection failure',
      investigate_protocol: 'Investigate protocol / L4 fit',
      review_cdn_bypass: 'Review CDN routing',
    },
    checkedAt: ts => `Checked ${ts}`,
    observationOnly: 'Observation only',
    unknown: 'Unknown',
  },
  fa: {
    triggerTitle: 'عیب‌یابی کاربر',
    triggerAria: name => 'عیب‌یابی ' + name,
    eyebrow: 'عیب‌یابی کاربر',
    subtitle: 'دسترسی واقعی پیکربندی‌شده و شواهد ۱۰ دقیقه اخیر به‌صورت درخواستی برای یک IP دقیق.',
    refresh: 'بروزرسانی',
    close: 'بستن',
    retry: 'تلاش دوباره',
    actualAccess: 'دسترسی فعلی',
    whitelistEnforced: 'لیست سفید فعال',
    publicModeBypass: 'حالت عمومی · محدودیت کاربر اعمال نمی‌شود',
    publicModeNote: 'حالت عمومی فعال است. هر کاربری می‌تواند از DNS استفاده کند و وضعیت مجاز/مسدود یا سقف مصرف هر کاربر تا زمان فعال‌سازی لیست سفید اعمال نمی‌شود.',
    statusLabel: 'دسترسی مؤثر',
    groupsLabel: 'گروه‌های DNS',
    usageLabel: 'مصرف و سقف',
    afterLimitLabel: 'پس از سقف',
    expiresLabel: 'انقضا',
    devicesLabel: 'دستگاه‌های فعال',
    rangesLabel: 'بازه‌های ثبت‌شده',
    allGroups: 'همه گروه‌ها',
    noGroups: 'هیچ‌کدام',
    noGroupsWarn: 'هیچ گروه DNS به این کاربر اختصاص داده نشده است؛ مسیرهای گروهی اعمال نمی‌شوند.',
    never: 'بدون انقضا',
    unlimited: 'نامحدود',
    stoppedAtLimit: 'توقف در سقف',
    accessActive: 'مجاز',
    accessDisabled: 'غیرفعال (مسدود)',
    accessOnHold: d => d > 0 ? `در انتظار (${d} روز از اولین فعالیت)` : 'در انتظار اولین فعالیت',
    accessExpired: date => `منقضی‌شده (${date})`,
    accessBlocked: 'متوقف در سقف ترافیک',
    accessThrottled: mbps => `محدودشده (${mbps} مگابیت پس از سقف)`,
    recentEvidence: 'شواهد اخیر',
    windowBadge: m => `${m} دقیقه اخیر`,
    selectedIPLabel: 'IP دقیق',
    portalIPTag: 'IP پورتال',
    noExactIPTitle: 'IP دقیقی برای استعلام وجود ندارد',
    noExactIPDesc: 'عیب‌یابی اخیر فقط برای یک آدرس دقیق IPv4 یا IPv6 اجرا می‌شود. هیچ درخواستی ارسال نشد.',
    rangesNotQueried: ranges => `موارد غیردقیق بدون استعلام: ${ranges}`,
    resolverCaveat: 'فقط مشاهده برای IP دقیق انتخاب‌شده. نودهای نمایش‌داده‌شده نود مقصد/لبهٔ مسیر از لاگ‌های DNS و اتصال هستند و لزوماً رزالور پاسخ‌دهندهٔ DNS نیستند.',
    loading: ip => `در حال دریافت شواهد ۱۰ دقیقه اخیر برای ${ip}…`,
    fetchFailed: 'دریافت شواهد اخیر کاربر ناموفق بود',
    emptyEvidence: (ip, m) => `هیچ شواهد DNS یا اتصالی برای ${ip} در ${m} دقیقه اخیر ثبت نشده است.`,
    emptyFiltered: 'دامنه‌ای با این فیلتر مطابقت ندارد.',
    incompleteTitle: 'داده‌های تله‌متری ناقص است',
    incompleteNodesLabel: 'نودهای لبه با تله‌متری ناقص',
    edgeNodesReported: (ok, q) => `${ok} از ${q} نود لبه گزارش دادند`,
    edgeNodesFailed: n => `${n} ناموفق`,
    edgeNodesSkipped: n => `${n} ردشده`,
    logIngestionLabel: 'ثبت لاگ',
    logDropped: n => `${fmt(n)} حذف‌شده`,
    logState: { complete: 'کامل', degraded: 'کاهش‌یافته', unknown: 'نامشخص' },
    statDNS: 'پرس‌وجوی DNS',
    statDomains: n => `${fmt(n)} دامنه`,
    statRouted: 'مسیریابی موفق / L4',
    statDirectSub: n => `${fmt(n)} مستقیم`,
    statErrors: 'خطا / بدون اتصال',
    statFailedConns: n => `${fmt(n)} خطای L7`,
    statIncomplete: 'ناقص / نامشخص',
    statCoveragePartial: 'تله‌متری ناقص',
    statCoverageComplete: 'پوشش کامل',
    filters: { all: 'همه', errors: 'خطاها', incomplete: 'ناقص', routed: 'مسیریابی‌شده', direct: 'مستقیم' },
    dnsCell: 'DNS',
    routeCell: 'مسیر (مقصد)',
    connsCell: 'اتصال‌ها / خطاها',
    routeNodeLabel: 'نود مسیر',
    groupLabel: 'گروه',
    layerLabel: 'لایه',
    dnsQueriesCount: n => `${fmt(n)} پرس‌وجو`,
    dnsCachedOnly: '۰ در بازه (DNS کش‌شده/قبلی)',
    lastDNSLabel: 'آخرین',
    connsDone: n => `${fmt(n)} بسته‌شده`,
    connsActive: n => `${fmt(n)} فعال`,
    connsActiveUnknown: 'اتصال فعال L7 نامشخص',
    connsFailed: n => `${fmt(n)} ناموفق`,
    connsL4: n => `${fmt(n)} L4`,
    connsNone: 'موردی ثبت نشده',
    confidenceLabel: 'اطمینان',
    confidence: { high: 'بالا', medium: 'متوسط', low: 'پایین' },
    category: {
      l7_ok: 'L7 موفق',
      l7_active: 'L7 فعال',
      l7_failed: 'L7 خطا',
      l7_no_conn: 'L7 بدون اتصال',
      l4: 'مسیر L4',
      direct: 'مستقیم',
      incomplete_data: 'داده ناقص',
      inconclusive: 'نامشخص',
    },
    gapsLabel: 'شکاف‌های پوشش',
    gaps: {
      log_telemetry_unknown: 'وضعیت ثبت لاگ نامشخص است',
      log_events_dropped: 'برخی رویدادهای لاگ حذف شده‌اند',
      log_flush_backlog: 'صف ذخیره لاگ عقب مانده است',
      log_ingestion_degraded: 'ثبت لاگ دچار افت شده است',
      unknown_node_id: 'شناسه نود مسیر نامشخص است',
      active_l7_failed: 'دریافت اتصال‌های فعال L7 ناموفق بود',
      active_l7_unavailable: 'تله‌متری فعال L7 در دسترس نیست',
      active_l7_skipped: 'نود به دلیل سقف استعلام L7 رد شد',
      active_l7_missing: 'اطلاعات اتصال فعال L7 موجود نیست',
      node_telemetry_unknown: 'وضعیت تله‌متری نود لبه نامشخص است',
      node_unknown: 'اطلاعات نود لبه موجود نیست',
      remote_poll_stale: 'همگام‌سازی نود لبه قدیمی است',
      remote_poll_failed: 'همگام‌سازی نود لبه ناموفق بود',
      remote_poll_unknown: 'وضعیت همگام‌سازی نود لبه نامشخص است',
      dns_unsettled: 'پاسخ‌های DNS اخیر هنوز تثبیت نشده‌اند',
      awaiting_remote_poll: 'در انتظار همگام‌سازی نود لبه',
      awaiting_log_commit: 'در انتظار ثبت نهایی لاگ',
      unscoped_conn_ambiguity: 'ابهام در تطبیق دامنه اتصال',
      unknown_l7_outcome: 'نتیجه اتصال L7 نامشخص است',
    },
    probeLabel: 'پروب کش‌شده',
    probe: {
      open: 'باز',
      degraded_direct: 'مستقیم ناپایدار',
      sanctioned: 'تحریم‌شده',
      filtered: 'فیلترشده',
      non_http: 'غیر HTTP',
      inconclusive: 'نامشخص',
    },
    recommendationLabel: 'یادداشت مشاهده',
    recommendation: {
      none: 'اقدامی پیشنهاد نشده',
      observe: 'ادامه مشاهده',
      inspect_node: 'بررسی نود لبه مقصد',
      inspect_logs: 'بررسی ثبت لاگ',
      inspect_l7_failure: 'بررسی خطای اتصال L7',
      investigate_protocol: 'بررسی پروتکل / نیاز به L4',
      review_cdn_bypass: 'بررسی مسیریابی CDN',
    },
    checkedAt: ts => `بررسی ${ts}`,
    observationOnly: 'فقط مشاهده',
    unknown: 'نامشخص',
  },
};

start(async st => {
  const publicMode = !!st && !st.whitelist;
  $('public-banner').hidden = !publicMode;
  $('public-switch').hidden = !isSuperadmin();
  let groups: Group[] = [], clients: Client[] = [], templates: Template[] = [];
  const selected = new Set<number>();
  const limit = 50;
  const search = $<HTMLInputElement>('q');
  search.value = new URLSearchParams(location.search).get("q") || '';
  const status = $<HTMLSelectElement>('client-status');
  const sort = $<HTMLSelectElement>('client-sort');
  const prev = $<HTMLButtonElement>('client-prev');
  const next = $<HTMLButtonElement>('client-next');
  const selectAll = $<HTMLInputElement>('c-select-all');
  let page = 1, total = 0, request = 0, debounce: number | undefined;
  const gname = (id: number) => (groups.find(g => g.id === id) || { name: '#' + id }).name;
  const findClient = (id: number) => clients.find(c => c.id === id) || null;
  const cdText = () => CD_COPY[getLang()] || CD_COPY.en;
  const isPublicMode = () => (appStatus ? !appStatus.whitelist : publicMode);

  // ---------- client troubleshooting dialog (superadmin, on-demand, no persistence) ----------
  let diagDialog: HTMLDialogElement | null = null;
  let diagOpener: HTMLElement | null = null;
  let diagLastClientId = 0;
  let diagClient: Client | null = null;
  let diagSelectedIP = '';
  let diagReport: ClientDiagReport | null = null;
  let diagLoading = false;
  let diagError = '';
  let diagFilter: DiagFilter = 'all';
  let diagSeq = 0;

  function diagLayer(d: ClientDiagDomain): string {
    const raw = (d.layer || '').trim().toUpperCase();
    if (raw) return raw;
    if (d.scope?.layer === 1) return 'L7';
    if (d.scope?.layer === 2) return 'L4';
    if (d.scope?.layer === 0) return 'DIRECT';
    return '';
  }

  function diagCategory(d: ClientDiagDomain): string {
    return (d.category || d.status || 'inconclusive').toLowerCase();
  }

  function isDiagError(d: ClientDiagDomain): boolean {
    const cat = diagCategory(d);
    return cat === 'l7_failed' || cat === 'l7_no_conn' || (d.l7_failed ?? 0) > 0;
  }

  function isDiagIncomplete(d: ClientDiagDomain): boolean {
    const cat = diagCategory(d);
    return cat === 'incomplete_data' || cat === 'inconclusive' || !!(d.coverage?.gaps && d.coverage.gaps.length);
  }

  function isDiagRouted(d: ClientDiagDomain): boolean {
    const cat = diagCategory(d);
    return cat === 'l7_ok' || cat === 'l7_active' || cat === 'l4';
  }

  function categoryTone(cat: string): { pill: string; card: string } {
    if (cat === 'l7_failed') return { pill: 'pill--error', card: 'cd-item--error' };
    if (cat === 'l7_no_conn' || cat === 'incomplete_data' || cat === 'inconclusive') return { pill: 'pill--warn', card: 'cd-item--warn' };
    if (cat === 'l7_ok' || cat === 'l7_active') return { pill: 'pill--ok', card: 'cd-item--ok' };
    if (cat === 'l4') return { pill: 'pill--info', card: 'cd-item--info' };
    return { pill: 'pill--off', card: '' };
  }

  function translateGap(gap: string, copy: DiagCopy): string {
    return copy.gaps[gap] || gap;
  }

  function formatDiagTime(ts?: number): string {
    const ms = toMs(ts);
    return ms ? clock(ms) : '';
  }

  function computeAccess(c: Client, copy: DiagCopy): { tone: string; label: string } {
    const eff = c.effective_status || c.status || (c.enabled ? 'active' : 'disabled');
    const expired = !!c.expires && c.expires.slice(0, 10) < new Date().toISOString().slice(0, 10);
    if (!c.enabled || eff === 'disabled') return { tone: 'pill--error', label: copy.accessDisabled };
    if (eff === 'on_hold') return { tone: 'pill--info', label: copy.accessOnHold(c.on_hold_days || 0) };
    if (eff === 'expired' || expired) return { tone: 'pill--error', label: copy.accessExpired(c.expires.slice(0, 10)) };
    if (c.blocked || (eff === 'limited' && !c.speed_mbps)) return { tone: 'pill--error', label: copy.accessBlocked };
    if (c.throttled || (eff === 'limited' && c.speed_mbps > 0)) return { tone: 'pill--warn', label: copy.accessThrottled(c.speed_mbps) };
    return { tone: 'pill--ok', label: copy.accessActive };
  }

  function renderAccessSection(c: Client, nonExact: string[], copy: DiagCopy): string {
    const pub = isPublicMode();
    const acc = computeAccess(c, copy);
    const limitGb = c.limit_gb ?? 0;
    const speedMbps = c.speed_mbps ?? 0;
    const usedBytes = c.used_bytes ?? 0;
    const clientGroups = Array.isArray(c.groups) ? c.groups : [];
    const lim = limitGb > 0 ? limitGb + ' GB' : copy.unlimited;
    const afterLimit = limitGb > 0 ? (speedMbps > 0 ? speedMbps + ' Mbps' : copy.stoppedAtLimit) : '—';
    const exp = c.expires ? c.expires : copy.never;
    const grpHtml = c.all_groups
      ? '<span class="tag tag--dns">' + esc(copy.allGroups) + '</span>'
      : clientGroups.length
        ? clientGroups.map(id => '<span class="tag">' + esc(gname(id)) + '</span>').join('')
        : '<span class="pill pill--warn">' + esc(copy.noGroups) + '</span>';
    const activeDev = c.active_devices ?? 0;
    const maxDev = c.max_devices ?? 0;
    const devRow = (activeDev > 0 || maxDev > 0)
      ? '<div class="cd-kv"><span class="cd-kv-label">' + esc(copy.devicesLabel) + '</span><span class="cd-kv-val mono tnum"><bdi dir="ltr">' + fmt(activeDev) + ' / ' + fmt(maxDev || 3) + '</bdi></span></div>'
      : '';
    const rangesRow = nonExact.length
      ? '<div class="cd-kv cd-kv--full"><span class="cd-kv-label">' + esc(copy.rangesLabel) + '</span><span class="cd-kv-val">'
        + nonExact.map(r => '<span class="tag mono"><bdi dir="ltr">' + esc(r) + '</bdi></span>').join('') + '</span></div>'
      : '';
    return '<section class="cd-section" aria-label="' + esc(copy.actualAccess) + '">'
      + '<div class="cd-section-head">'
      + '<h3 class="cd-section-title">' + icon('i-shield', 'icon-14') + '<span>' + esc(copy.actualAccess) + '</span></h3>'
      + '<span class="pill ' + (pub ? 'pill--warn' : 'pill--accent') + '">' + esc(pub ? copy.publicModeBypass : copy.whitelistEnforced) + '</span>'
      + '</div>'
      + (pub ? '<div class="cd-banner cd-banner--warn">' + icon('i-globe', 'icon-16') + '<div class="cd-banner-body"><span>' + esc(copy.publicModeNote) + '</span></div></div>' : '')
      + (!c.all_groups && !clientGroups.length ? '<div class="cd-banner cd-banner--warn">' + icon('i-alert', 'icon-16') + '<div class="cd-banner-body"><span>' + esc(copy.noGroupsWarn) + '</span></div></div>' : '')
      + '<div class="cd-access-card">'
      + '<div class="cd-access-top"><span class="cd-kv-label">' + esc(copy.statusLabel) + ':</span><span class="pill ' + acc.tone + '">' + esc(acc.label) + '</span></div>'
      + '<div class="cd-kv-grid">'
      + '<div class="cd-kv"><span class="cd-kv-label">' + esc(copy.usageLabel) + '</span><span class="cd-kv-val mono tnum"><bdi dir="ltr">' + esc(bytes(usedBytes)) + ' / ' + esc(lim) + '</bdi></span></div>'
      + '<div class="cd-kv"><span class="cd-kv-label">' + esc(copy.afterLimitLabel) + '</span><span class="cd-kv-val mono"><bdi dir="ltr">' + esc(afterLimit) + '</bdi></span></div>'
      + '<div class="cd-kv"><span class="cd-kv-label">' + esc(copy.expiresLabel) + '</span><span class="cd-kv-val mono"><bdi dir="ltr">' + esc(exp) + '</bdi></span></div>'
      + devRow
      + '<div class="cd-kv cd-kv--full"><span class="cd-kv-label">' + esc(copy.groupsLabel) + '</span><span class="cd-kv-val">' + grpHtml + '</span></div>'
      + rangesRow
      + '</div></div></section>';
  }

  function renderIncompleteBanner(r: ClientDiagReport, copy: DiagCopy): string {
    const incNodes = Array.isArray(r.incomplete_nodes) ? r.incomplete_nodes.filter(Boolean) : [];
    const cov = r.coverage;
    const gaps = Array.isArray(cov?.gaps) ? cov!.gaps.filter(Boolean) : [];
    const logState = (cov?.log_ingestion?.state || '').toLowerCase();
    const dropped = cov?.log_ingestion?.dropped ?? 0;
    const nodeIssues = (cov?.nodes || []).filter(n =>
      (n.active_l7_status && n.active_l7_status !== 'complete')
      || (n.poll_status && n.poll_status !== 'local' && n.poll_status !== 'ok')
      || !!n.active_error
      || !!n.poll_error
    );
    const hasIncomplete = cov?.complete === false
      || incNodes.length > 0
      || gaps.length > 0
      || (cov?.nodes_failed ?? 0) > 0
      || (cov?.nodes_skipped ?? 0) > 0
      || (logState !== '' && logState !== 'complete')
      || dropped > 0
      || nodeIssues.length > 0;
    if (!hasIncomplete) return '';

    const parts: string[] = [];
    if (cov && (cov.nodes_queried ?? 0) > 0) {
      const nodeBits = [copy.edgeNodesReported(cov.nodes_succeeded ?? 0, cov.nodes_queried ?? 0)];
      if ((cov.nodes_failed ?? 0) > 0) nodeBits.push(copy.edgeNodesFailed(cov.nodes_failed!));
      if ((cov.nodes_skipped ?? 0) > 0) nodeBits.push(copy.edgeNodesSkipped(cov.nodes_skipped!));
      parts.push('<div>' + esc(nodeBits.join(' · ')) + '</div>');
    }
    if (incNodes.length) {
      parts.push('<div><b>' + esc(copy.incompleteNodesLabel) + ':</b> '
        + incNodes.map(n => '<span class="tag mono"><bdi dir="ltr">' + esc(n) + '</bdi></span>').join(' ') + '</div>');
    }
    if ((logState && logState !== 'complete') || dropped > 0) {
      const logBits = [copy.logIngestionLabel + ': ' + (copy.logState[logState] || logState || copy.unknown)];
      if (dropped > 0) logBits.push(copy.logDropped(dropped));
      parts.push('<div>' + esc(logBits.join(' · ')) + '</div>');
    }
    if (gaps.length) {
      parts.push('<div class="cd-gaps">' + gaps.map(g => '<span class="cd-gap-chip">' + esc(translateGap(g, copy)) + '</span>').join('') + '</div>');
    }
    if (nodeIssues.length) {
      parts.push('<ul class="cd-node-errors">' + nodeIssues.slice(0, 6).map(n => {
        const name = n.node_name || (n.node_id ? '#' + n.node_id : copy.unknown);
        const detail = [n.active_error, n.poll_error].filter(Boolean).join(' · ')
          || [n.active_l7_status && n.active_l7_status !== 'complete' ? 'active L7: ' + n.active_l7_status : '', n.poll_status && n.poll_status !== 'local' && n.poll_status !== 'ok' ? 'poll: ' + n.poll_status : ''].filter(Boolean).join(' · ');
        return '<li><bdi class="mono" dir="ltr">' + esc(name) + '</bdi>: ' + esc(detail) + '</li>';
      }).join('') + '</ul>');
    }

    return '<div class="cd-banner cd-banner--warn" role="status">'
      + icon('i-alert', 'icon-16')
      + '<div class="cd-banner-body"><span class="cd-banner-title">' + esc(copy.incompleteTitle) + '</span>' + parts.join('') + '</div>'
      + '</div>';
  }

  function renderDomainCard(d: ClientDiagDomain, copy: DiagCopy): string {
    const cat = diagCategory(d);
    const tone = categoryTone(cat);
    const catText = copy.category[cat] || cat;
    const layer = diagLayer(d);
    const layerCls = layer === 'L7' ? 'tag--l7' : layer === 'L4' ? 'tag--l4' : '';
    const grp = d.group_name || (d.group_id ? gname(d.group_id) : '—');
    const nd = d.node_name || (d.node_id ? '#' + d.node_id : '—');
    const queries = d.dns_queries ?? 0;
    const lastDns = formatDiagTime(d.last_dns_ts || d.timestamps?.last_dns_ts);
    const dnsHtml = queries > 0
      ? '<span class="tnum">' + esc(copy.dnsQueriesCount(queries)) + '</span>'
        + (lastDns ? '<span class="muted mono"><bdi dir="ltr">' + esc(copy.lastDNSLabel) + ' ' + esc(lastDns) + '</bdi></span>' : '')
      : '<span class="muted">' + esc(copy.dnsCachedOnly) + '</span>';

    const routeBits: string[] = [];
    if (layer) routeBits.push('<span class="tag ' + layerCls + '">' + esc(layer) + '</span>');
    routeBits.push('<span>' + esc(copy.groupLabel) + ': <b>' + esc(grp) + '</b></span>');
    if (nd !== '—' || layer !== 'DIRECT') {
      routeBits.push('<span>' + esc(copy.routeNodeLabel) + ': <bdi class="mono" dir="ltr">' + esc(nd) + '</bdi></span>');
    }

    const activeIncomplete = !!d.coverage?.active_l7 && !['complete', 'not_applicable'].includes(d.coverage.active_l7);
    const connBits: string[] = [];
    if ((d.l7_failed ?? 0) > 0) connBits.push('<span class="cd-err-text tnum">' + esc(copy.connsFailed(d.l7_failed!)) + '</span>');
    if ((d.l7_active_conns ?? 0) > 0) connBits.push('<span class="tnum">' + esc(copy.connsActive(d.l7_active_conns!)) + '</span>');
    else if (activeIncomplete) connBits.push('<span class="muted">' + esc(copy.connsActiveUnknown) + '</span>');
    if ((d.l7_conns ?? 0) > 0) connBits.push('<span class="tnum">' + esc(copy.connsDone(d.l7_conns!)) + '</span>');
    if ((d.l4_conns ?? 0) > 0) connBits.push('<span class="tnum">' + esc(copy.connsL4(d.l4_conns!)) + '</span>');
    const up = d.bytes_up ?? 0, down = d.bytes_down ?? 0;
    if (up > 0 || down > 0) {
      connBits.push('<span class="muted mono tnum"><bdi dir="ltr">↑ ' + esc(bytes(up)) + ' / ↓ ' + esc(bytes(down)) + '</bdi></span>');
    }
    const connHtml = connBits.length ? connBits.join(' · ') : '<span class="muted">' + esc(copy.connsNone) + '</span>';

    const confKey = (d.confidence || '').toLowerCase();
    const confBadge = confKey ? '<span class="tag">' + esc(copy.confidenceLabel) + ': ' + esc(copy.confidence[confKey] || d.confidence) + '</span>' : '';
    const probeKey = (d.probe_status || '').toLowerCase();
    const probeBadge = probeKey ? '<span class="tag">' + esc(copy.probeLabel) + ': ' + esc(copy.probe[probeKey] || d.probe_status) + '</span>' : '';
    const gaps = (d.coverage?.gaps || []).filter(Boolean);
    const gapsHtml = gaps.length
      ? '<div class="cd-gaps">' + gaps.map(g => '<span class="cd-gap-chip">' + esc(translateGap(g, copy)) + '</span>').join('') + '</div>'
      : '';
    const noteText = typeof d.note === 'string' ? d.note.trim() : '';
    const recAction = typeof d.recommendation === 'string' ? '' : (d.recommendation?.action || '').trim();
    const recReason = typeof d.recommendation === 'string' ? d.recommendation.trim() : (d.recommendation?.reason || '').trim();
    const recLabel = recAction && recAction !== 'none' ? (copy.recommendation[recAction] || recAction) : '';
    const recLine = [recLabel, recReason && recReason !== noteText ? recReason : ''].filter(Boolean).join(' — ');

    return '<article class="cd-item ' + tone.card + '">'
      + '<div class="cd-item-head">'
      + '<span class="cd-domain"><bdi dir="ltr">' + esc(d.domain) + '</bdi></span>'
      + '<span class="cd-badges"><span class="pill ' + tone.pill + '">' + esc(catText) + '</span>' + confBadge + probeBadge + '</span>'
      + '</div>'
      + '<div class="cd-meta-grid">'
      + '<div class="cd-meta-cell"><span class="cd-meta-k">' + esc(copy.dnsCell) + '</span><span class="cd-meta-v">' + dnsHtml + '</span></div>'
      + '<div class="cd-meta-cell"><span class="cd-meta-k">' + esc(copy.routeCell) + '</span><span class="cd-meta-v">' + routeBits.join(' ') + '</span></div>'
      + '<div class="cd-meta-cell"><span class="cd-meta-k">' + esc(copy.connsCell) + '</span><span class="cd-meta-v">' + connHtml + '</span></div>'
      + '</div>'
      + gapsHtml
      + (noteText ? '<p class="cd-item-note">' + esc(noteText) + '</p>' : '')
      + (recLine ? '<p class="cd-item-note"><b>' + esc(copy.recommendationLabel) + ':</b> ' + esc(recLine) + '</p>' : '')
      + '</article>';
  }

  function renderEvidenceSection(exact: ExactIPEntry[], nonExact: string[], copy: DiagCopy): string {
    const winMins = diagReport?.window_minutes || 10;
    if (!exact.length) {
      return '<section class="cd-section" aria-label="' + esc(copy.recentEvidence) + '">'
        + '<div class="cd-section-head"><h3 class="cd-section-title">' + icon('i-activity', 'icon-14') + '<span>' + esc(copy.recentEvidence) + '</span></h3></div>'
        + '<div class="cd-banner cd-banner--info" role="status">'
        + icon('i-alert', 'icon-16')
        + '<div class="cd-banner-body">'
        + '<span class="cd-banner-title">' + esc(copy.noExactIPTitle) + '</span>'
        + '<span>' + esc(copy.noExactIPDesc) + '</span>'
        + (nonExact.length ? '<span class="mono"><bdi dir="ltr">' + esc(copy.rangesNotQueried(nonExact.join(', '))) + '</bdi></span>' : '')
        + '</div></div></section>';
    }

    const activeEntry = exact.find(x => x.ip === diagSelectedIP) || exact[0];
    const ipControl = exact.length > 1
      ? '<label class="cd-ip-label" for="cd-ip">' + esc(copy.selectedIPLabel) + '</label>'
        + '<select id="cd-ip" class="cd-ip-select" dir="ltr">'
        + exact.map(entry => '<option value="' + esc(entry.ip) + '"' + (entry.ip === activeEntry.ip ? ' selected' : '') + '>'
          + esc(entry.ip) + (entry.cc ? ' (' + esc(entry.cc) + ')' : '') + (entry.fromAuth ? ' · ' + esc(copy.portalIPTag) : '')
          + '</option>').join('')
        + '</select>'
      : '<span class="cd-ip-label">' + esc(copy.selectedIPLabel) + '</span>'
        + '<span class="cd-ip-single">' + flag(activeEntry.cc) + '<bdi dir="ltr">' + esc(activeEntry.ip) + '</bdi>'
        + (activeEntry.fromAuth ? ' <span class="tag">' + esc(copy.portalIPTag) + '</span>' : '')
        + '</span>';

    let bodyHtml = '';
    if (diagLoading) {
      bodyHtml = '<div class="cd-loading" role="status" aria-live="polite">' + icon('i-refresh', 'icon-16') + '<span>' + esc(copy.loading(activeEntry.ip)) + '</span></div>';
    } else if (diagError) {
      bodyHtml = '<div class="cd-banner cd-banner--error" role="alert">'
        + icon('i-alert', 'icon-16')
        + '<div class="cd-banner-body"><span class="cd-banner-title">' + esc(copy.fetchFailed) + '</span><span>' + esc(diagError) + '</span></div>'
        + '<div class="cd-banner-actions"><button type="button" class="btn" data-cd-retry>' + esc(copy.retry) + '</button></div>'
        + '</div>';
    } else if (diagReport) {
      const domains = Array.isArray(diagReport.domains) ? diagReport.domains : [];
      const totalDNS = domains.reduce((sum, d) => sum + (d.dns_queries ?? 0), 0);
      const totalFailedConns = domains.reduce((sum, d) => sum + (d.l7_failed ?? 0), 0);
      const errCount = domains.filter(isDiagError).length;
      const incCount = domains.filter(isDiagIncomplete).length;
      const routedCount = domains.filter(isDiagRouted).length;
      const directCount = domains.filter(d => diagCategory(d) === 'direct').length;
      const incompleteBanner = renderIncompleteBanner(diagReport, copy);
      const coverageIncomplete = incompleteBanner !== '';

      const summaryHtml = '<div class="cd-summary-grid">'
        + '<div class="cd-stat"><span class="cd-stat-label">' + esc(copy.statDNS) + '</span><span class="cd-stat-value">' + fmt(totalDNS) + '</span><span class="cd-stat-sub">' + esc(copy.statDomains(domains.length)) + '</span></div>'
        + '<div class="cd-stat' + (routedCount > 0 ? ' cd-stat--ok' : '') + '"><span class="cd-stat-label">' + esc(copy.statRouted) + '</span><span class="cd-stat-value">' + fmt(routedCount) + '</span><span class="cd-stat-sub">' + esc(copy.statDirectSub(directCount)) + '</span></div>'
        + '<div class="cd-stat' + (errCount > 0 || totalFailedConns > 0 ? ' cd-stat--error' : '') + '"><span class="cd-stat-label">' + esc(copy.statErrors) + '</span><span class="cd-stat-value">' + fmt(errCount) + '</span><span class="cd-stat-sub">' + esc(copy.statFailedConns(totalFailedConns)) + '</span></div>'
        + '<div class="cd-stat' + (incCount > 0 || coverageIncomplete ? ' cd-stat--warn' : '') + '"><span class="cd-stat-label">' + esc(copy.statIncomplete) + '</span><span class="cd-stat-value">' + fmt(incCount) + '</span><span class="cd-stat-sub">' + esc(coverageIncomplete ? copy.statCoveragePartial : copy.statCoverageComplete) + '</span></div>'
        + '</div>';

      if (!domains.length) {
        bodyHtml = incompleteBanner + summaryHtml + '<div class="cd-empty">' + esc(copy.emptyEvidence(activeEntry.ip, winMins)) + '</div>';
      } else {
        const filterDefs: [DiagFilter, number][] = [
          ['all', domains.length],
          ['errors', errCount],
          ['incomplete', incCount],
          ['routed', routedCount],
          ['direct', directCount],
        ];
        const filterHtml = '<div class="cd-filters" role="group" aria-label="' + esc(copy.recentEvidence) + '">'
          + filterDefs.map(([key, count]) =>
            '<button type="button" class="cd-chip" data-cd-filter="' + key + '" aria-pressed="' + (diagFilter === key ? 'true' : 'false') + '">'
            + esc(copy.filters[key]) + ' <b>' + fmt(count) + '</b></button>'
          ).join('') + '</div>';

        const filtered = domains.filter(d => {
          if (diagFilter === 'errors') return isDiagError(d);
          if (diagFilter === 'incomplete') return isDiagIncomplete(d);
          if (diagFilter === 'routed') return isDiagRouted(d);
          if (diagFilter === 'direct') return diagCategory(d) === 'direct';
          return true;
        });

        const listHtml = filtered.length
          ? '<div class="cd-list">' + filtered.map(d => renderDomainCard(d, copy)).join('') + '</div>'
          : '<div class="cd-empty">' + esc(copy.emptyFiltered) + '</div>';

        bodyHtml = incompleteBanner + summaryHtml + filterHtml + listHtml;
      }
    }

    return '<section class="cd-section" aria-label="' + esc(copy.recentEvidence) + '">'
      + '<div class="cd-section-head">'
      + '<h3 class="cd-section-title">' + icon('i-activity', 'icon-14') + '<span>' + esc(copy.recentEvidence) + '</span></h3>'
      + '<span class="pill pill--off">' + esc(copy.windowBadge(winMins)) + '</span>'
      + '</div>'
      + '<div class="cd-ip-bar">' + ipControl + '<span class="cd-ip-spacer"></span></div>'
      + (nonExact.length ? '<p class="cd-note">' + esc(copy.rangesNotQueried(nonExact.join(', '))) + '</p>' : '')
      + '<p class="cd-note">' + esc(copy.resolverCaveat) + '</p>'
      + bodyHtml
      + '</section>';
  }

  function activeDiagFocusSelector(): string | undefined {
    if (!diagDialog) return undefined;
    const el = document.activeElement as HTMLElement | null;
    if (!el || !diagDialog.contains(el)) return undefined;
    if (el.id === 'cd-ip') return '#cd-ip';
    if (el.id === 'cd-refresh') return '#cd-refresh';
    if (el.id === 'cd-close') return '#cd-close';
    const filterKey = el.getAttribute('data-cd-filter');
    if (filterKey) return '[data-cd-filter="' + filterKey + '"]';
    if (el.hasAttribute('data-cd-retry')) return '[data-cd-retry]';
    if (el.closest('footer') && el.hasAttribute('data-cd-close')) return 'footer [data-cd-close]';
    return undefined;
  }

  function renderDiagnosisDialog(preserveFocusSelector?: string) {
    if (!diagDialog || !diagClient) return;
    const focusTarget = preserveFocusSelector || activeDiagFocusSelector();
    const lang = getLang();
    const copy = cdText();
    diagDialog.dir = lang === 'fa' ? 'rtl' : 'ltr';
    diagDialog.lang = lang;
    const { exact, nonExact } = extractClientIPs(diagClient);
    if (exact.length && !exact.some(x => x.ip === diagSelectedIP)) {
      diagSelectedIP = exact[0].ip;
      diagReport = null;
      diagError = '';
    } else if (!exact.length) {
      diagSelectedIP = '';
      diagReport = null;
      diagError = '';
    }
    const checkedMs = toMs(diagReport?.checked_at);
    const footMeta = [
      checkedMs ? copy.checkedAt(dateTime(checkedMs)) : '',
      copy.observationOnly,
    ].filter(Boolean).join(' · ');

    diagDialog.innerHTML = '<div class="cd-shell">'
      + '<header class="cd-header">'
      + '<div class="cd-head-main">'
      + '<div class="cd-kicker"><span class="cd-eyebrow">' + esc(copy.eyebrow) + '</span></div>'
      + '<h2 id="cd-title" class="cd-title">' + esc(diagClient.name) + '</h2>'
      + '<p id="cd-subtitle" class="cd-subtitle">' + esc(copy.subtitle) + '</p>'
      + '</div>'
      + '<div class="cd-head-actions">'
      + '<button type="button" id="cd-refresh" class="cd-icon-btn' + (diagLoading ? ' is-busy' : '') + '"' + (!diagSelectedIP || diagLoading ? ' disabled' : '') + ' aria-label="' + esc(copy.refresh) + '" title="' + esc(copy.refresh) + '">' + icon('i-refresh', 'icon-16') + '<span class="cd-refresh-label">' + esc(copy.refresh) + '</span></button>'
      + '<button type="button" id="cd-close" class="cd-icon-btn" data-cd-close aria-label="' + esc(copy.close) + '" title="' + esc(copy.close) + '">' + icon('i-x', 'icon-16') + '</button>'
      + '</div>'
      + '</header>'
      + '<div class="cd-body">'
      + renderAccessSection(diagClient, nonExact, copy)
      + renderEvidenceSection(exact, nonExact, copy)
      + '</div>'
      + '<footer class="cd-footer">'
      + '<span class="cd-foot-meta">' + esc(footMeta) + '</span>'
      + '<button type="button" class="btn" data-cd-close>' + esc(copy.close) + '</button>'
      + '</footer>'
      + '</div>';

    if (focusTarget) {
      const target = diagDialog.querySelector<HTMLElement>(focusTarget);
      if (target && !(target as HTMLButtonElement).disabled) {
        target.focus({ preventScroll: true });
      } else {
        (diagDialog.querySelector<HTMLElement>('#cd-ip') || diagDialog.querySelector<HTMLElement>('#cd-close'))?.focus({ preventScroll: true });
      }
    }
  }

  async function loadDiagnosis() {
    if (!isSuperadmin() || !diagDialog?.open || !diagClient) return;
    if (!diagSelectedIP || !isExactIP(diagSelectedIP)) return;
    const seq = ++diagSeq;
    diagLoading = true;
    diagError = '';
    renderDiagnosisDialog();
    try {
      const qs = new URLSearchParams({ client: diagSelectedIP, minutes: '10' });
      const res = await get<ClientDiagReport>('diagnostics/client?' + qs.toString());
      if (seq !== diagSeq || !diagDialog?.open) return;
      diagReport = res;
      diagLoading = false;
      renderDiagnosisDialog();
    } catch (er) {
      if (seq !== diagSeq || !diagDialog?.open) return;
      diagReport = null;
      diagLoading = false;
      diagError = er instanceof Error ? er.message : String(er);
      renderDiagnosisDialog();
    }
  }

  function ensureDiagnosisDialog(): HTMLDialogElement {
    if (diagDialog) return diagDialog;
    const d = document.createElement('dialog');
    d.id = 'cd-dialog';
    d.className = 'cd-dialog';
    d.setAttribute('aria-labelledby', 'cd-title');
    d.setAttribute('aria-describedby', 'cd-subtitle');
    document.body.appendChild(d);

    d.addEventListener('click', e => {
      if (e.target === d) { d.close(); return; }
      const target = e.target as HTMLElement;
      if (target.closest('[data-cd-close]')) { d.close(); return; }
      if (target.closest('#cd-refresh') || target.closest('[data-cd-retry]')) {
        void loadDiagnosis();
        return;
      }
      const fBtn = target.closest<HTMLElement>('[data-cd-filter]');
      if (fBtn) {
        const nextFilter = fBtn.getAttribute('data-cd-filter') as DiagFilter;
        if (nextFilter && nextFilter !== diagFilter) {
          diagFilter = nextFilter;
          renderDiagnosisDialog('[data-cd-filter="' + nextFilter + '"]');
        }
      }
    });

    d.addEventListener('change', e => {
      const sel = e.target as HTMLSelectElement;
      if (sel.id !== 'cd-ip') return;
      const val = sel.value.trim();
      if (!isExactIP(val)) return;
      diagSelectedIP = val;
      diagFilter = 'all';
      diagReport = null;
      diagError = '';
      void loadDiagnosis();
    });

    d.addEventListener('close', () => {
      diagSeq++;
      const restoreId = diagLastClientId;
      const restoreEl = diagOpener;
      diagOpener = null;
      diagClient = null;
      diagSelectedIP = '';
      diagReport = null;
      diagLoading = false;
      diagError = '';
      diagFilter = 'all';
      if (restoreEl && restoreEl.isConnected) restoreEl.focus({ preventScroll: true });
      else if (restoreId) document.querySelector<HTMLElement>('[data-diagnose="' + restoreId + '"]')?.focus({ preventScroll: true });
    });

    diagDialog = d;
    return d;
  }

  function openDiagnosis(c: Client, opener: HTMLElement | null) {
    if (!isSuperadmin()) return;
    const d = ensureDiagnosisDialog();
    diagSeq++;
    diagOpener = opener || (document.activeElement as HTMLElement | null);
    diagLastClientId = c.id;
    diagClient = c;
    diagFilter = 'all';
    diagReport = null;
    diagError = '';
    diagLoading = false;
    const { exact } = extractClientIPs(c);
    diagSelectedIP = exact.length ? exact[0].ip : '';
    renderDiagnosisDialog();
    if (!d.open) d.showModal();
    const initialFocus = d.querySelector<HTMLElement>('#cd-ip') || d.querySelector<HTMLElement>('#cd-close');
    initialFocus?.focus({ preventScroll: true });
    if (diagSelectedIP && isExactIP(diagSelectedIP)) {
      void loadDiagnosis();
    }
  }

  function statusBadge(c: Client): string {
    const st = c.effective_status || c.status || (c.enabled ? 'active' : 'disabled');
    if (st === 'on_hold') return ' <span class="badge" style="background:var(--info-weak);color:var(--info)">' + esc(t('clients.on_hold')) + (c.on_hold_days ? ' (' + c.on_hold_days + 'd)' : '') + '</span>';
    if (c.blocked && c.enabled) return ' <span class="badge" style="background:var(--error-weak);color:var(--error)">' + esc(t('clients.stopped')) + '</span>';
    if (c.throttled) return ' <span class="badge" style="background:var(--warn-weak);color:var(--warn)">' + esc(t('clients.throttled')) + '</span>';
    return '';
  }

  function updateBulkBar() {
    const bar = $('bulk-bar');
    bar.hidden = selected.size === 0;
    $('bulk-count').textContent = t('clients.bulk_selected', { n: selected.size });
    selectAll.checked = clients.length > 0 && clients.every(c => selected.has(c.id));
  }

  function row(c: Client): string {
    const lim = c.limit_gb * 1e9, over = c.limit_gb > 0 && c.used_bytes >= lim;
    const pct = c.limit_gb > 0 ? Math.min(100, c.used_bytes / lim * 100) : 0;
    const exp = c.expires ? c.expires : t('common.never');
    const expired = !!c.expires && c.expires.slice(0, 10) < new Date().toISOString().slice(0, 10);
    const activeDev = c.active_devices ?? 0;
    const maxDev = c.max_devices ?? 0;
    const devBadge = (activeDev > 0 || maxDev > 0)
      ? '<span class="badge" style="width:max-content;margin-top:2px">' + esc(t('clients.devices_badge', { active: activeDev, max: maxDev || 3 })) + '</span>'
      : '';
    return '<tr class="' + (c.enabled ? '' : 'off') + '">'
      + '<td><input type="checkbox" data-sel="' + c.id + '"' + (selected.has(c.id) ? ' checked' : '') + ' aria-label="Select ' + esc(c.name) + '"></td>'
      + '<td><label class="switch"><input type="checkbox" data-toggle="' + c.id + '" ' + (c.enabled ? 'checked' : '') + ' aria-label="Enable ' + esc(c.name) + '"><i></i></label></td>'
      + '<td><b style="font-weight:600">' + esc(c.name) + '</b>' + statusBadge(c) + (c.next_plan ? ' <span class="badge">↻</span>' : '') + '</td>'
      + '<td><div class="ips" dir="ltr">' + c.ips.map((ip, j) => '<span class="ip">' + flag(c.ccs[j]) + esc(ip) + '</span>').join('') + devBadge + '</div></td>'
      + '<td><div class="grp">' + (c.all_groups ? '<span class="tag tag--dns">' + esc(t('common.all')) + '</span>' : c.groups.map(g => '<span class="tag">' + esc(gname(g)) + '</span>').join('')) + '</div></td>'
      + '<td><div class="use" dir="ltr"><span' + (over ? ' style="color:var(--warn)"' : '') + '>' + bytes(c.used_bytes) + ' / ' + (c.limit_gb ? c.limit_gb + ' GB' : '∞') + '</span>' + (c.limit_gb ? '<div class="meter' + (over ? ' meter--warn' : '') + '"><i style="width:' + pct + '%"></i></div>' : '') + '</div></td>'
      + '<td class="mono muted" dir="ltr">' + (c.limit_gb ? (c.speed_mbps ? c.speed_mbps + ' Mbps' : esc(t('clients.stopped'))) : '') + '</td>'
      + '<td class="mono muted" dir="ltr"' + (expired ? ' style="color:var(--error)"' : '') + '>' + esc(exp) + '</td>'
      + '<td class="r">'
      + (isSuperadmin() ? '<button type="button" class="icon-btn cd-trigger" data-diagnose="' + c.id + '" title="' + esc(cdText().triggerTitle) + '" aria-label="' + esc(cdText().triggerAria(c.name)) + '" aria-haspopup="dialog">' + icon('i-activity', 'icon-16') + '</button>' : '')
      + '<button class="icon-btn" data-key="' + c.id + '" title="' + esc(t('clients.copy_link')) + '" aria-label="' + esc(t('clients.copy_link')) + '">' + icon('i-key', 'icon-16') + '</button><button class="icon-btn" data-edit="' + c.id + '" aria-label="' + esc(t('common.edit')) + '">' + icon('i-edit', 'icon-16') + '</button><button class="icon-btn danger" data-del="' + c.id + '" aria-label="' + esc(t('common.delete')) + '">' + icon('i-trash', 'icon-16') + '</button></td></tr>';
  }

  function draw() {
    const filtered = search.value.trim() || status.value !== 'all';
    $('rows').innerHTML = clients.length ? clients.map(row).join('')
      : '<tr><td colspan="9" class="empty">' + esc(t(filtered ? 'clients.no_match' : 'clients.empty')) + '</td></tr>';
    prev.disabled = page === 1;
    next.disabled = page * limit >= total;
    $('client-page').textContent = t('clients.page', { first: total ? (page - 1) * limit + 1 : 0, last: Math.min(page * limit, total), total });
    updateBulkBar();
  }

  function fillTemplateSelects() {
    const opts = '<option value="0">' + esc(t('clients.template_none')) + '</option>'
      + templates.map(tp => '<option value="' + tp.id + '">' + esc(tp.name) + ' (' + tp.limit_gb + ' GB / ' + tp.duration_days + 'd)</option>').join('');
    $('c-tpl').innerHTML = opts;
    $('c-next-tpl').innerHTML = opts;
    $('imp-tpl').innerHTML = opts;
  }

  function drawTemplatesModal() {
    const superAdmin = isSuperadmin();
    $('tpl-form').hidden = !superAdmin;
    $('tpl-save').hidden = !superAdmin;
    $('tpl-rows').innerHTML = templates.length ? templates.map(tp =>
      '<tr><td><b>' + esc(tp.name) + '</b></td><td class="mono" dir="ltr">' + tp.limit_gb + ' GB</td><td class="mono" dir="ltr">' + tp.duration_days + '</td><td>' + (tp.on_hold_default ? '✓' : '—') + '</td>'
      + '<td class="r">' + (superAdmin ? '<button class="icon-btn danger" data-tpl-del="' + tp.id + '" aria-label="' + esc(t('common.delete')) + '">' + icon('i-trash', 'icon-16') + '</button>' : '') + '</td></tr>'
    ).join('') : '<tr><td colspan="5" class="empty">' + esc(t('templates.empty')) + '</td></tr>';
  }

  async function loadTemplates() {
    try {
      templates = await get<Template[]>('templates');
      fillTemplateSelects();
      drawTemplatesModal();
    } catch { templates = []; }
  }

  async function load(): Promise<void> {
    const id = ++request;
    const query = new URLSearchParams({ page: String(page), limit: String(limit), q: search.value.trim(), status: status.value, sort: sort.value });
    const result = await get<ClientPage>('clients?' + query);
    if (id !== request) return;
    const lastPage = Math.max(1, Math.ceil(result.total / limit));
    if (page > lastPage) {
      page = lastPage;
      return load();
    }
    clients = result.items;
    total = result.total;
    if (diagDialog?.open && diagClient) {
      const updated = findClient(diagClient.id);
      if (updated) {
        diagClient = updated;
        renderDiagnosisDialog();
      }
    }
    draw();
  }

  groups = await get<Group[]>('groups');
  await Promise.all([load(), loadTemplates()]);
  const filteredLoad = () => {
    clearTimeout(debounce);
    page = 1;
    void load().catch(fail);
  };
  search.addEventListener('input', () => {
    ++request;
    clearTimeout(debounce);
    debounce = window.setTimeout(filteredLoad, 250);
  });
  status.addEventListener('change', filteredLoad);
  sort.addEventListener('change', filteredLoad);
  prev.addEventListener('click', () => { if (page > 1) { --page; void load().catch(fail); } });
  next.addEventListener('click', () => { if (page * limit < total) { ++page; void load().catch(fail); } });
  selectAll.addEventListener('change', () => {
    for (const c of clients) {
      if (selectAll.checked) selected.add(c.id);
      else selected.delete(c.id);
    }
    draw();
  });
  $('bulk-clear').addEventListener('click', () => { selected.clear(); draw(); });
  window.addEventListener('dns-ui:lang', () => {
    draw();
    fillTemplateSelects();
    drawTemplatesModal();
    if (diagDialog?.open && diagClient) renderDiagnosisDialog();
  });

  // export
  $('btn-export-csv').addEventListener('click', () => {
    const q = new URLSearchParams({ format: 'csv', q: search.value.trim(), status: status.value, sort: sort.value });
    location.href = 'api/v1/clients/export?' + q;
  });
  $('btn-export-json').addEventListener('click', () => {
    const q = new URLSearchParams({ format: 'json', q: search.value.trim(), status: status.value, sort: sort.value });
    location.href = 'api/v1/clients/export?' + q;
  });

  // import
  async function runImport(dryRun: boolean) {
    const body = {
      format: $<HTMLSelectElement>('imp-fmt').value,
      data: $<HTMLTextAreaElement>('imp-data').value,
      dry_run: dryRun,
      template_id: +$<HTMLSelectElement>('imp-tpl').value || 0,
    };
    const res = await post<{ valid?: number; created?: number; conflicts?: { row: number; name: string; error: string }[]; errors?: { row: number; name: string; error: string }[] }>('clients/import', body);
    const prevEl = $('imp-preview');
    const cLen = (res.conflicts || []).length, eLen = (res.errors || []).length;
    if (dryRun) {
      prevEl.hidden = false;
      prevEl.innerHTML = '<div><b>' + esc(t('clients.import_summary', { valid: res.valid ?? 0, conflicts: cLen, errors: eLen })) + '</b>'
        + (cLen + eLen ? '<div style="margin-top:6px;font-size:12px">' + [...(res.conflicts || []), ...(res.errors || [])].slice(0, 8).map(x => 'Row ' + x.row + ' (' + esc(x.name) + '): ' + esc(x.error)).join('<br>') + '</div>' : '')
        + '</div>';
    } else {
      closeModals();
      toast('Imported ' + (res.created ?? 0) + ' client(s)');
      await load();
    }
  }
  $('imp-dry').addEventListener('click', () => busy($('imp-dry'), () => runImport(true).catch(fail)));
  $('imp-go').addEventListener('click', () => busy($('imp-go'), () => runImport(false).catch(fail)));

  // templates CRUD
  $('tpl-save').addEventListener('click', () => busy($('tpl-save'), async () => {
    const body = {
      name: $<HTMLInputElement>('tpl-name').value.trim(),
      limit_gb: +$<HTMLInputElement>('tpl-limit').value || 0,
      speed_mbps: +$<HTMLInputElement>('tpl-speed').value || 0,
      duration_days: +$<HTMLInputElement>('tpl-days').value || 0,
      max_devices: +$<HTMLInputElement>('tpl-dev').value || 3,
      on_hold_default: $<HTMLInputElement>('tpl-hold').checked,
      all_groups: true,
      reset: 'month',
    };
    try {
      await post('templates', body);
      $<HTMLInputElement>('tpl-name').value = '';
      toast('Template saved');
      await loadTemplates();
    } catch (er) { fail(er); }
  }));

  // editor
  let self: Client | null = null, grp: number[] = [], scope = 'all';
  function drawScope() { $('c-scope').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.getAttribute('data-v') === scope)); $('picker').hidden = scope !== 'sel'; }
  function drawGrp() { $('c-grp').innerHTML = grp.map(g => '<span class="ptag" style="font-family:inherit">' + esc(gname(g)) + '<button type="button" data-rm="' + g + '" aria-label="Remove">' + icon('i-x', 'icon-14') + '</button></span>').join(''); }
  function drawList() {
    const q = $<HTMLInputElement>('c-grp-q').value.trim().toLowerCase();
    const hits = groups.filter(g => grp.indexOf(g.id) < 0 && (!q || g.name.toLowerCase().includes(q)));
    $('c-grp-list').innerHTML = hits.length ? hits.map(g => '<div data-add="' + g.id + '" style="font-family:inherit">' + esc(g.name) + '</div>').join('') : '<div><small>' + (groups.length ? 'No group matches' : 'No DNS groups yet') + '</small></div>';
  }
  const v = (id: string) => $<HTMLInputElement>(id);
  const syncHoldVisibility = () => { $('c-hold-row').hidden = $<HTMLSelectElement>('c-status').value !== 'on_hold'; };
  $<HTMLSelectElement>('c-status').addEventListener('change', syncHoldVisibility);
  $<HTMLSelectElement>('c-tpl').addEventListener('change', () => {
    const tid = +$<HTMLSelectElement>('c-tpl').value;
    const tp = templates.find(x => x.id === tid);
    if (!tp) return;
    v('c-limit').value = String(tp.limit_gb);
    v('c-speed').value = String(tp.speed_mbps);
    v('c-max-dev').value = String(tp.max_devices || 3);
    $<HTMLSelectElement>('c-reset').value = tp.reset || 'month';
    if (tp.all_groups && isSuperadmin()) { scope = 'all'; grp = []; }
    else { scope = 'sel'; grp = (tp.group_ids || []).slice(); }
    if (tp.on_hold_default) {
      v('c-on').checked = true;
      $<HTMLSelectElement>('c-status').value = 'on_hold';
      v('c-hold-days').value = String(tp.duration_days || 30);
      v('c-exp').value = '';
    } else {
      $<HTMLSelectElement>('c-status').value = 'active';
      v('c-hold-days').value = '0';
      if (tp.duration_days > 0) {
        const d = new Date(Date.now() + tp.duration_days * 86400_000);
        v('c-exp').value = d.toISOString().slice(0, 10);
      }
    }
    syncHoldVisibility(); drawScope(); drawGrp();
  });

  function fill(c: Client | null) {
    self = c;
    $('c-title').textContent = c ? t('clients.edit_client') : t('clients.add_client');
    $<HTMLSelectElement>('c-tpl').value = '0';
    v('c-on').checked = c ? c.enabled : true;
    $<HTMLSelectElement>('c-status').value = c ? (c.status === 'on_hold' ? 'on_hold' : (c.enabled ? 'active' : 'disabled')) : 'active';
    v('c-hold-days').value = String(c && c.on_hold_days ? c.on_hold_days : 30);
    v('c-name').value = c ? c.name : '';
    $<HTMLTextAreaElement>('c-ips').value = c ? c.ips.join('\n') : '';
    v('c-max-dev').value = String(c && c.max_devices ? c.max_devices : 3);
    grp = c ? c.groups.slice() : (isSuperadmin() ? [] : groups.map(g => g.id));
    scope = (c && !c.all_groups) || !isSuperadmin() ? 'sel' : 'all';
    v('c-limit').value = String(c ? c.limit_gb : 50); v('c-speed').value = String(c ? c.speed_mbps : 2);
    $<HTMLSelectElement>('c-reset').value = c ? c.reset : 'month';
    v('c-exp').value = c ? c.expires : '';
    const nextSel = $<HTMLSelectElement>('c-next-tpl');
    const customOpt = nextSel.querySelector<HTMLOptionElement>('option[value="-1"]');
    if (customOpt) customOpt.remove();
    if (c && c.next_plan && !c.next_plan.template_id) {
      const opt = document.createElement('option');
      opt.value = '-1';
      opt.textContent = 'Custom queued plan (' + c.next_plan.limit_gb + ' GB / ' + c.next_plan.duration_days + 'd)';
      nextSel.appendChild(opt);
      nextSel.value = '-1';
    } else {
      nextSel.value = String(c && c.next_plan && c.next_plan.template_id ? c.next_plan.template_id : 0);
    }
    $('c-reset-use').hidden = !c;
    $('c-rotate-key').hidden = !c;
    syncHoldVisibility(); drawScope(); drawGrp();
  }

  document.addEventListener('click', async e => {
    const el = e.target as HTMLElement;
    const bulkBtn = el.closest<HTMLElement>('[data-bulk]');
    if (bulkBtn) {
      const action = bulkBtn.getAttribute('data-bulk')!;
      const ids = Array.from(selected);
      if (!ids.length) return;
      const body: Record<string, unknown> = { ids, action };
      if (action === 'delete' && !await confirmBox('Delete ' + ids.length + ' clients?', 'Their IPs will no longer be able to use the resolver.', 'Delete', true)) return;
      if (action === 'extenddays') {
        const raw = window.prompt('Extend expiry by how many days?', '30');
        if (!raw) return;
        body.days = +raw || 30;
      } else if (action === 'applytemplate') {
        if (!templates.length) { toast('No templates available', 'err'); return; }
        const list = templates.map(tp => tp.id + ': ' + tp.name).join('\n');
        const raw = window.prompt('Enter template ID:\n' + list, String(templates[0].id));
        if (!raw) return;
        body.template_id = +raw;
      } else if (action === 'setgroups') {
        const list = groups.map(g => g.id + ': ' + g.name).join('\n');
        const hint = isSuperadmin() ? 'Enter comma-separated group IDs (empty = all):\n' : 'Enter comma-separated group IDs:\n';
        const raw = window.prompt(hint + list, '');
        if (raw === null) return;
        const gids = raw.split(',').map(x => +x.trim()).filter(Boolean);
        if (!isSuperadmin() && gids.length === 0) { toast('Pick at least one allowed DNS group ID', 'err'); return; }
        body.all_groups = gids.length === 0;
        body.groups = gids;
      }
      try {
        const res = await post<{ affected: number }>('clients/bulk', body);
        selected.clear();
        toast('Updated ' + res.affected + ' client(s)');
        await load();
      } catch (er) { fail(er); }
      return;
    }
    const tplDel = el.closest('[data-tpl-del]');
    if (tplDel) {
      const id = +tplDel.getAttribute('data-tpl-del')!;
      try { await del('templates/' + id); toast('Template deleted'); await loadTemplates(); } catch (er) { fail(er); }
      return;
    }
    const diagBtn = el.closest<HTMLElement>('[data-diagnose]');
    if (diagBtn) {
      if (!isSuperadmin()) return;
      const c = findClient(+diagBtn.getAttribute('data-diagnose')!);
      if (c) openDiagnosis(c, diagBtn);
      return;
    }
    const ed = el.closest('[data-edit]'); if (ed) { fill(findClient(+ed.getAttribute('data-edit')!)); openModal('m-client'); return; }
    const ky = el.closest('[data-key]');
    if (ky) {
      const c = findClient(+ky.getAttribute('data-key')!);
      if (!c) return;
      try {
        const r = await post<{ portal_url: string }>('clients/' + c.id + '/key', { rotate: false });
        await copyText(r.portal_url);
        toast('Connect link copied for ' + c.name);
      } catch (er) { fail(er); }
      return;
    }
    const dl = el.closest('[data-del]');
    if (dl) {
      const c = findClient(+dl.getAttribute('data-del')!);
      if (!c) return;
      if (await confirmBox('Delete ' + c.name + '?', 'Its IPs can no longer use the resolver.')) {
        try { await del('clients/' + c.id); selected.delete(c.id); toast(c.name + ' deleted'); await load(); } catch (er) { fail(er); }
      }
      return;
    }
    if (el.closest('[data-new]')) fill(null);
    const sb = el.closest('#c-scope button'); if (sb) { scope = sb.getAttribute('data-v')!; drawScope(); return; }
    const add = el.closest('[data-add]'); if (add) { grp.push(+add.getAttribute('data-add')!); v('c-grp-q').value = ''; drawGrp(); drawList(); return; }
    const rm = el.closest('[data-rm]'); if (rm) { grp.splice(grp.indexOf(+rm.getAttribute('data-rm')!), 1); drawGrp(); return; }
    if (!el.closest('#picker')) $('c-grp-list').hidden = true;
  });

  document.addEventListener('change', async e => {
    const inp = e.target as HTMLInputElement;
    const selID = inp.getAttribute('data-sel');
    if (selID) {
      if (inp.checked) selected.add(+selID);
      else selected.delete(+selID);
      updateBulkBar();
      return;
    }
    const id = inp.getAttribute('data-toggle'); if (!id) return;
    try { await patch('clients/' + id, { enabled: inp.checked }); await load(); } catch (er) { fail(er); inp.checked = !inp.checked; }
  });
  v('c-grp-q').addEventListener('focus', () => { drawList(); $('c-grp-list').hidden = false; });
  v('c-grp-q').addEventListener('input', () => { drawList(); $('c-grp-list').hidden = false; });

  $('c-save').addEventListener('click', () => busy($('c-save'), async () => {
    const maxDev = Math.max(1, Math.min(100, +v('c-max-dev').value || 3));
    const stVal = $<HTMLSelectElement>('c-status').value;
    const nextTid = +$<HTMLSelectElement>('c-next-tpl').value;
    const nextTpl = templates.find(x => x.id === nextTid);
    const nextPlan: NextPlan | null = nextTid === -1 && self && self.next_plan
      ? self.next_plan
      : nextTpl ? {
        template_id: nextTpl.id,
        limit_gb: nextTpl.limit_gb,
        speed_mbps: nextTpl.speed_mbps,
        duration_days: nextTpl.duration_days,
        reset: nextTpl.reset,
        all_groups: nextTpl.all_groups,
        group_ids: nextTpl.group_ids || [],
        max_devices: nextTpl.max_devices || 3,
      } : null;
    const body = {
      name: v('c-name').value,
      enabled: stVal === 'disabled' ? false : v('c-on').checked,
      status: stVal,
      on_hold_days: stVal === 'on_hold' ? (+v('c-hold-days').value || 0) : 0,
      next_plan: nextPlan,
      ips: $<HTMLTextAreaElement>('c-ips').value.split(/[\s,]+/).filter(Boolean),
      max_devices: maxDev,
      all_groups: scope === 'all', groups: scope === 'all' ? [] : grp,
      limit_gb: +v('c-limit').value || 0, speed_mbps: +v('c-speed').value || 0,
      reset: $<HTMLSelectElement>('c-reset').value, expires: v('c-exp').value,
    };
    if (scope === 'sel' && !grp.length) { toast('Pick at least one DNS group, or choose All.', 'err'); return; }
    try {
      await (self ? put('clients/' + self.id, body) : post('clients', body));
      closeModals(); toast(body.name + ' saved'); await load();
    } catch (er) { fail(er); }
  }));

  $('c-reset-use').addEventListener('click', async () => {
    if (!self) return;
    if (!await confirmBox('Reset usage for ' + self.name + '?', 'The recorded traffic counter for this client will be set back to 0.', 'Reset usage', true)) {
      openModal('m-client');
      return;
    }
    await busy($('c-reset-use'), async () => {
      try { await post('clients/' + self!.id + '/reset'); closeModals(); toast('Usage of ' + self!.name + ' reset'); await load(); } catch (er) { fail(er); }
    });
  });

  $('c-rotate-key').addEventListener('click', () => busy($('c-rotate-key'), async () => {
    if (!self) return;
    try {
      const r = await post<{ portal_url: string }>('clients/' + self.id + '/key', { rotate: true });
      await copyText(r.portal_url);
      toast('Portal key rotated and new link copied for ' + self.name);
    } catch (er) { fail(er); }
  }));
});

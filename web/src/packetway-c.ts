// Shared PacketWay Phase C types, EN/FA RTL localization fallback helper, and scoped styles.
// Checks i18n `t(key)` first so coordinator-managed translation bundles override automatically.
import { getLang, t } from './i18n';

// ---------- C1 types ----------

export interface BypassCandidateMeta {
  confidence?: string | number;
  evidence?: string;
  impacted_groups?: number[];
  estimated_savings?: string | null;
  currency?: string;
  eligible?: boolean;
}

// ---------- C2 types ----------

export interface EncryptedDnsNode {
  node_id: number;
  name: string;
  requested: string[];
  bound: string[];
  status: string;
  doh_url: string;
  dot_hostname: string;
  error: string;
}

export interface EncryptedDnsStatusResponse {
  nodes: EncryptedDnsNode[];
}

// ---------- C3 types ----------

export interface L4PortSpec {
  proto: string;
  from: number | '';
  to?: number | '';
}

export interface L4StandbyFields {
  standby_node_id?: number;
  standby_pool_ip?: string;
  standby_ports?: L4PortSpec[];
  standby_status?: string;
}

// ---------- EN / FA RTL localization fallback ----------

export const PACKETWAY_C_EN: Record<string, string> = {
  // C1 · Bypass recommendation evidence & savings
  'packetway_c.c1.col_confidence': 'Confidence',
  'packetway_c.c1.col_savings': 'Forecast savings',
  'packetway_c.c1.col_measured': 'Measured traffic',
  'packetway_c.c1.col_groups': 'Impacted groups',
  'packetway_c.c1.eligible': 'Eligible',
  'packetway_c.c1.suppressed': 'Suppressed',
  'packetway_c.c1.suppressed_tip': 'Ineligible or suppressed (e.g. mixed auth/login host, stale probe, or already bypassed).',
  'packetway_c.c1.forecast_badge': 'Forecast',
  'packetway_c.c1.measured_badge': 'Measured',
  'packetway_c.c1.savings_unavailable': 'Unavailable',
  'packetway_c.c1.forecast_note': 'Measured traffic reflects observed bytes; forecast savings are estimated avoidable egress cost and require manual M5 preview before global changes.',
  'packetway_c.c1.conf_high': 'High',
  'packetway_c.c1.conf_medium': 'Medium',
  'packetway_c.c1.conf_low': 'Low',
  'packetway_c.c1.conf_unknown': 'Unknown',
  'packetway_c.c1.recheck': 'Re-check',
  'packetway_c.c1.rollback': 'Rollback',
  'packetway_c.c1.checked_banner': 'Download check for {domain}',
  'packetway_c.c1.bypassed': 'Bypassed traffic',
  'packetway_c.c1.applied_banner': 'Global bypass applied for {domain}. Verify reachability or roll back if access degrades.',
  'packetway_c.c1.dismiss': 'Dismiss',
  'packetway_c.c1.down_share': '{pct}% down',

  // C2 · Encrypted DNS observability & verified client setup
  'packetway_c.c2.title': 'Encrypted DNS (DoH / DoT) Status',
  'packetway_c.c2.refresh': 'Refresh',
  'packetway_c.c2.remote_only': 'Remote-only DNS deployment',
  'packetway_c.c2.nodes_ready': '{ok}/{total} ready',
  'packetway_c.c2.loading': 'Checking encrypted DNS listeners…',
  'packetway_c.c2.unavailable': 'Encrypted DNS status is currently unavailable.',
  'packetway_c.c2.empty': 'No DNS nodes reported encrypted listener status.',
  'packetway_c.c2.col_node': 'Node',
  'packetway_c.c2.col_status': 'Status',
  'packetway_c.c2.col_requested': 'Requested listeners',
  'packetway_c.c2.col_bound': 'Bound listeners',
  'packetway_c.c2.col_endpoints': 'Endpoints',
  'packetway_c.c2.none': 'None',
  'packetway_c.c2.mismatch': 'Listener mismatch',
  'packetway_c.c2.status_ready': 'Ready',
  'packetway_c.c2.status_degraded': 'Degraded',
  'packetway_c.c2.status_error': 'Error',
  'packetway_c.c2.status_disabled': 'Disabled',
  'packetway_c.c2.status_unknown': 'Unavailable',
  'packetway_c.c2.setup_title': 'Verified client setup instructions',
  'packetway_c.c2.setup_node': 'Verified resolver',
  'packetway_c.c2.setup_unverified': 'No node has verified bound DoH/DoT listeners yet. Resolve certificate, SNI, or port conflicts above before publishing client setup instructions.',
  'packetway_c.c2.migration_note': 'Plaintext DNS (UDP/TCP 53) stays available during migration. Client auth tokens are redacted in examples.',
  'packetway_c.c2.doh_label': 'DNS over HTTPS (DoH)',
  'packetway_c.c2.dot_label': 'DNS over TLS (DoT)',
  'packetway_c.c2.doh_hint': 'Browsers (Chrome, Firefox), Windows 11, macOS/iOS profile. Authenticated format: {url}/<client-token>',
  'packetway_c.c2.dot_hint': 'Android Private DNS, routers, systemd-resolved. Authenticated SNI format: <client-token>.{host}',
  'packetway_c.c2.copy': 'Copy',
  'packetway_c.c2.copied': '{label} copied',
  'packetway_c.c2.node_error_prefix': 'Affected node ({name}):',

  // C3 · Standby L4 edge in DNS group editor
  'packetway_c.c3.status_primary': 'Primary',
  'packetway_c.c3.status_standby': 'Standby',
  'packetway_c.c3.status_unavailable': 'Unavailable',
  'packetway_c.c3.standby_label': 'Standby L4 edge',
  'packetway_c.c3.standby_none': 'None (primary-only)',
  'packetway_c.c3.standby_hint': 'Optional failover L4 edge with its own pool IP and port bindings. Existing sessions may need to reconnect on cutover.',
  'packetway_c.c3.standby_ports': 'Standby ports',
  'packetway_c.c3.standby_pool': 'Standby Pool IP',
  'packetway_c.c3.add_port': 'Add standby port',
  'packetway_c.c3.copy_primary': 'Copy primary ports',
  'packetway_c.c3.tag_standby': 'Standby',
  'packetway_c.c3.same_as_primary': '(primary)',
  'packetway_c.c3.off': '(off)',
  'packetway_c.c3.no_l4': '(no L4)',
  'packetway_c.c3.no_pool': '(no pool IPs)',
  'packetway_c.c3.auto': 'Auto',
  'packetway_c.c3.free': 'free',
  'packetway_c.c3.standby_ok': 'Available binding on {pool} for {ports}. Activation requires both edge acknowledgements.',
  'packetway_c.c3.standby_collision': 'Standby port collision on {node}. Choose another standby pool IP, adjust standby ports, or switch to another L4 node.',
  'packetway_c.c3.standby_invalid_port': 'Invalid standby port rows ({rows}): enter integer ports between 1 and 65535 with end ≥ start.',
  'packetway_c.c3.standby_need_port': 'Enter at least one valid standby Layer 4 port between 1 and 65535.',
  'packetway_c.c3.standby_need_pool': 'Select a valid standby pool IP (or wait for auto-selection) before saving.',
  'packetway_c.c3.standby_checking': 'Standby Layer 4 check is still in progress.',
  'packetway_c.c3.standby_distinct': 'Standby L4 edge must be different from the primary L4 edge.',
  'packetway_c.c3.standby_cap_err': 'Standby validation failed: {err}',
};

export const PACKETWAY_C_FA: Record<string, string> = {
  // C1
  'packetway_c.c1.col_confidence': 'اطمینان',
  'packetway_c.c1.col_savings': 'صرفه‌جویی پیش‌بینی‌شده',
  'packetway_c.c1.col_measured': 'ترافیک اندازه‌گیری‌شده',
  'packetway_c.c1.col_groups': 'گروه‌های متأثر',
  'packetway_c.c1.eligible': 'واجد شرایط',
  'packetway_c.c1.suppressed': 'محدودشده',
  'packetway_c.c1.suppressed_tip': 'واجد شرایط نیست یا سرکوب شده (مانند دامنه ترکیبی ورود/دانلود، بررسی قدیمی یا بایپس موجود).',
  'packetway_c.c1.forecast_badge': 'پیش‌بینی',
  'packetway_c.c1.measured_badge': 'اندازه‌گیری‌شده',
  'packetway_c.c1.savings_unavailable': 'ناموجود',
  'packetway_c.c1.forecast_note': 'ترافیک اندازه‌گیری‌شده حجم واقعی مشاهده‌شده است؛ صرفه‌جویی پیش‌بینی‌شده برآورد هزینه قابل‌اجتناب است و تغییرات سراسری نیازمند پیش‌نمایش و تأیید دستی M5 هستند.',
  'packetway_c.c1.conf_high': 'بالا',
  'packetway_c.c1.conf_medium': 'متوسط',
  'packetway_c.c1.conf_low': 'پایین',
  'packetway_c.c1.conf_unknown': 'نامشخص',
  'packetway_c.c1.recheck': 'بررسی مجدد',
  'packetway_c.c1.rollback': 'بازگشت (Rollback)',
  'packetway_c.c1.checked_banner': 'بررسی دانلود {domain}',
  'packetway_c.c1.bypassed': 'ترافیک بایپس‌شده',
  'packetway_c.c1.applied_banner': 'بایپس سراسری برای {domain} اعمال شد. دسترسی را دوباره بررسی کنید یا در صورت افت کیفیت بازگردانید.',
  'packetway_c.c1.dismiss': 'بستن',
  'packetway_c.c1.down_share': '{pct}٪ دانلود',

  // C2
  'packetway_c.c2.title': 'وضعیت DNS رمزگذاری‌شده (DoH / DoT)',
  'packetway_c.c2.refresh': 'به‌روزرسانی',
  'packetway_c.c2.remote_only': 'استقرار DNS فقط روی نودهای راه دور',
  'packetway_c.c2.nodes_ready': '{ok}/{total} آماده',
  'packetway_c.c2.loading': 'در حال بررسی شنونده‌های DNS رمزگذاری‌شده…',
  'packetway_c.c2.unavailable': 'وضعیت DNS رمزگذاری‌شده در حال حاضر در دسترس نیست.',
  'packetway_c.c2.empty': 'هیچ نود DNS وضعیت شنونده رمزگذاری‌شده گزارش نکرده است.',
  'packetway_c.c2.col_node': 'نود',
  'packetway_c.c2.col_status': 'وضعیت',
  'packetway_c.c2.col_requested': 'شنونده‌های درخواستی',
  'packetway_c.c2.col_bound': 'شنونده‌های متصل (Bound)',
  'packetway_c.c2.col_endpoints': 'نشانی‌ها',
  'packetway_c.c2.none': 'هیچ',
  'packetway_c.c2.mismatch': 'عدم تطابق شنونده',
  'packetway_c.c2.status_ready': 'آماده',
  'packetway_c.c2.status_degraded': 'ناقص',
  'packetway_c.c2.status_error': 'خطا',
  'packetway_c.c2.status_disabled': 'غیرفعال',
  'packetway_c.c2.status_unknown': 'ناموجود',
  'packetway_c.c2.setup_title': 'راهنمای تأییدشده اتصال کلاینت',
  'packetway_c.c2.setup_node': 'رزولور تأییدشده',
  'packetway_c.c2.setup_unverified': 'هنوز هیچ نودی شنونده DoH/DoT تأییدشده و متصل ندارد. پیش از انتشار راهنمای کلاینت، خطاهای گواهی، SNI یا تداخل پورت را برطرف کنید.',
  'packetway_c.c2.migration_note': 'DNS ساده (UDP/TCP 53) در طول مهاجرت فعال می‌ماند. توکن‌های اختصاصی کلاینت در نمونه‌ها سانسور شده‌اند.',
  'packetway_c.c2.doh_label': 'DNS روی HTTPS (DoH)',
  'packetway_c.c2.dot_label': 'DNS روی TLS (DoT)',
  'packetway_c.c2.doh_hint': 'مرورگرها (کروم، فایرفاکس)، ویندوز ۱۱، macOS/iOS. الگوی احراز هویت: {url}/<client-token>',
  'packetway_c.c2.dot_hint': 'Private DNS اندروید، روترها، systemd-resolved. الگوی SNI احراز هویت: <client-token>.{host}',
  'packetway_c.c2.copy': 'کپی',
  'packetway_c.c2.copied': '{label} کپی شد',
  'packetway_c.c2.node_error_prefix': 'نود دارای خطا ({name}):',

  // C3
  'packetway_c.c3.status_primary': 'اصلی',
  'packetway_c.c3.status_standby': 'پشتیبان',
  'packetway_c.c3.status_unavailable': 'ناموجود',
  'packetway_c.c3.standby_label': 'نود پشتیبان لایه ۴ (Standby)',
  'packetway_c.c3.standby_none': 'ندارد (فقط نود اصلی)',
  'packetway_c.c3.standby_hint': 'نود پشتیبان اختیاری لایه ۴ با Pool IP و پورت‌های مستقل. در زمان جابه‌جایی ممکن است نشست‌های فعلی نیاز به اتصال مجدد داشته باشند.',
  'packetway_c.c3.standby_ports': 'پورت‌های پشتیبان',
  'packetway_c.c3.standby_pool': 'Pool IP پشتیبان',
  'packetway_c.c3.add_port': 'افزودن پورت پشتیبان',
  'packetway_c.c3.copy_primary': 'کپی پورت‌های اصلی',
  'packetway_c.c3.tag_standby': 'پشتیبان',
  'packetway_c.c3.same_as_primary': '(اصلی)',
  'packetway_c.c3.off': '(خاموش)',
  'packetway_c.c3.no_l4': '(بدون L4)',
  'packetway_c.c3.no_pool': '(بدون Pool IP)',
  'packetway_c.c3.auto': 'خودکار',
  'packetway_c.c3.free': 'آزاد',
  'packetway_c.c3.standby_ok': 'نشانی {pool} برای پورت‌های {ports} آزاد است. فعال‌سازی به تأیید هر دو نود نیاز دارد.',
  'packetway_c.c3.standby_collision': 'تداخل پورت پشتیبان در {node}. یک Pool IP دیگر انتخاب کنید، پورت‌ها را تغییر دهید یا نود L4 دیگری برگزینید.',
  'packetway_c.c3.standby_invalid_port': 'ردیف‌های پورت پشتیبان نامعتبر ({rows}): عدد صحیح بین ۱ تا ۶۵۵۳۵ با پایان ≥ شروع وارد کنید.',
  'packetway_c.c3.standby_need_port': 'حداقل یک پورت معتبر لایه ۴ بین ۱ تا ۶۵۵۳۵ برای نود پشتیبان وارد کنید.',
  'packetway_c.c3.standby_need_pool': 'پیش از ذخیره، یک Pool IP معتبر برای پشتیبان انتخاب کنید یا منتظر انتخاب خودکار بمانید.',
  'packetway_c.c3.standby_checking': 'بررسی پورت‌های پشتیبان لایه ۴ هنوز در حال انجام است.',
  'packetway_c.c3.standby_distinct': 'نود پشتیبان لایه ۴ باید متفاوت از نود اصلی باشد.',
  'packetway_c.c3.standby_cap_err': 'خطای اعتبارسنجی پشتیبان: {err}',
};

export function pwT(key: string, vars?: Record<string, string | number>): string {
  const translated = t(key, vars);
  if (translated && translated !== key) return translated;
  const lang = getLang();
  let out = (lang === 'fa' ? PACKETWAY_C_FA[key] : PACKETWAY_C_EN[key]) ?? PACKETWAY_C_EN[key] ?? key;
  if (vars) {
    for (const k of Object.keys(vars)) {
      out = out.split('{' + k + '}').join(String(vars[k]));
    }
  }
  return out;
}

// ---------- Formatting & redaction helpers ----------

export function formatSavingsAmount(amount: string | null | undefined, currency?: string): string | null {
  if (amount == null) return null;
  const trimmed = String(amount).trim();
  if (!trimmed) return null;
  const cur = (currency || '').trim().toUpperCase();
  if (!cur) return trimmed;
  if (cur === 'USD') return '$' + trimmed;
  if (cur === 'EUR') return '€' + trimmed;
  return `${trimmed} ${cur}`;
}

export function confidenceBadgeInfo(confidence: string | number | undefined): { label: string; cls: string } {
  if (typeof confidence === 'number' && Number.isFinite(confidence)) {
    const pct = confidence <= 1 && confidence >= 0 ? Math.round(confidence * 100) : Math.round(confidence);
    if (pct >= 75) return { label: `${pwT('packetway_c.c1.conf_high')} (${pct}%)`, cls: 'pill--ok' };
    if (pct >= 45) return { label: `${pwT('packetway_c.c1.conf_medium')} (${pct}%)`, cls: 'pill--warn' };
    return { label: `${pwT('packetway_c.c1.conf_low')} (${pct}%)`, cls: 'pill--off' };
  }
  const s = String(confidence || '').trim().toLowerCase();
  if (s === 'high') return { label: pwT('packetway_c.c1.conf_high'), cls: 'pill--ok' };
  if (s === 'medium' || s === 'med') return { label: pwT('packetway_c.c1.conf_medium'), cls: 'pill--warn' };
  if (s === 'low') return { label: pwT('packetway_c.c1.conf_low'), cls: 'pill--off' };
  if (s) return { label: s, cls: 'pill--off' };
  return { label: pwT('packetway_c.c1.conf_unknown'), cls: 'pill--off' };
}

/** Redacts any accidental token segment in a DoH URL query/path while keeping the public base URL intact. */
export function redactDoHUrl(raw: string): string {
  const s = (raw || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    if (u.searchParams.has('token')) u.searchParams.set('token', '<redacted>');
    const parts = u.pathname.split('/').filter(Boolean);
    const qIdx = parts.indexOf('dns-query');
    if (qIdx >= 0 && parts.length > qIdx + 1) {
      parts[qIdx + 1] = '<client-token>';
      u.pathname = '/' + parts.join('/');
    }
    return u.toString();
  } catch {
    return s;
  }
}

// ---------- Scoped RTL-safe CSS ----------

const STYLE_ID = 'pw-c-styles';

export function ensurePacketWayCStyles(): void {
  if (typeof document === 'undefined' || document.getElementById(STYLE_ID)) return;
  const st = document.createElement('style');
  st.id = STYLE_ID;
  st.textContent = `
/* C1 bypass recommendation evidence */
.pw-c1-note{font-size:calc(11.5px*var(--fs));color:var(--text-3);margin:6px 0 10px;line-height:1.45;}
.pw-c1-ev{display:block;font-size:calc(11px*var(--fs));color:var(--text-2);margin-top:3px;line-height:1.4;white-space:normal;word-break:break-word;}
.pw-c1-groups{display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;}
.pw-c1-sub{display:block;font-size:calc(10.5px*var(--fs));color:var(--text-3);margin-top:2px;}
.pw-c1-acts{display:flex;flex-wrap:wrap;gap:4px;align-items:center;}
.pw-c1-acts .btn{padding:3px 8px;font-size:calc(11.5px*var(--fs));min-height:26px;}
.pw-c1-row-suppressed{opacity:.72;}
.pw-c1-banner{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin:10px 0;padding:10px 12px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);font-size:calc(12.5px*var(--fs));}
.pw-c1-banner-acts{display:flex;flex-wrap:wrap;gap:6px;align-items:center;}

/* C2 encrypted DNS observability & verified setup */
.pw-c2-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;justify-content:space-between;padding-bottom:10px;}
.pw-c2-head-l{display:flex;flex-wrap:wrap;align-items:center;gap:8px;}
.pw-c2-chips{display:flex;flex-wrap:wrap;gap:4px;align-items:center;}
.pw-c2-chip-miss{background:var(--error-weak);color:var(--error);box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--error) 45%,transparent);}
.pw-c2-chip-ok{background:var(--ok-weak);color:var(--ok, #16a34a);}
.pw-c2-ep{display:flex;flex-direction:column;gap:4px;min-width:0;}
.pw-c2-ep-row{display:inline-flex;align-items:center;gap:6px;max-width:100%;font-size:calc(11.5px*var(--fs));}
.pw-c2-ep-row code{font-family:var(--font-mono);background:var(--surface-2);padding:2px 6px;border-radius:6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:260px;}
.pw-c2-err{font-size:calc(11.5px*var(--fs));color:var(--error);margin-top:4px;line-height:1.4;word-break:break-word;}
.pw-c2-setup{margin-top:14px;padding:12px 14px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);display:flex;flex-direction:column;gap:10px;}
.pw-c2-setup-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;}
.pw-c2-setup-head h3{margin:0;font-size:calc(13px*var(--fs));font-weight:650;}
.pw-c2-setup-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:10px;}
.pw-c2-setup-box{background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:10px 12px;display:flex;flex-direction:column;gap:6px;min-width:0;}
.pw-c2-setup-box b{font-size:calc(12.5px*var(--fs));}
.pw-c2-setup-box small{font-size:calc(11.5px*var(--fs));color:var(--text-3);line-height:1.45;word-break:break-word;}

/* C3 standby L4 section in DNS group modal */
.pw-c3-sep{border-top:1px dashed var(--border-strong);margin:14px 0 12px;padding-top:12px;}
.pw-c3-sub{font-family:var(--font-mono);font-size:calc(11.5px*var(--fs));color:var(--text-3);margin-top:3px;display:flex;flex-wrap:wrap;align-items:center;gap:5px;}
.pw-c3-sub b{color:var(--text-2);font-weight:600;}
.pw-c3-port-acts{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:4px;}
`;
  document.head.appendChild(st);
}

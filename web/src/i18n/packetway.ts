// Dedicated local EN/FA dictionary for PacketWay Phase B (B1–B5) admin UI.
// Kept self-contained so shared i18n registries remain clean during parallel integration.
import { getLang, type Lang } from './index';

export const packetwayEn: Record<string, string> = {
  'pw.link.title': 'DNS edge quality',
  'pw.link.help': 'Enable proactive DNS monitoring and add each resolver’s primary and standby paths. Each minute the resolver measures three TLS exchanges per link. Observe mode leaves preferences unchanged.',
  'pw.link.settings': 'Configure link monitoring',
  'pw.link.limits': 'Each minute counts once. Metrics cover the latest trigger windows. Jitter is p95 minus median latency. Recovery requires all three metrics at or below 75% of their limits.',
  'pw.link.mode': 'Mode',
  'pw.link.off': 'Off',
  'pw.link.observe': 'Observe only',
  'pw.link.auto': 'Automatic failover',
  'pw.link.confirm': 'Automatic failover can change the preferred edge of each monitored DNS node and later restore its original preference. Check both paths in observe mode first.',
  'pw.link.p95_ms': 'P95 latency (ms)',
  'pw.link.jitter_ms': 'Jitter (ms)',
  'pw.link.error_percent': 'Errors (%)',
  'pw.link.min_samples': 'Minimum samples',
  'pw.link.bad_windows': 'Bad windows',
  'pw.link.good_windows': 'Recovery windows',
  'pw.link.cooldown_seconds': 'Cooldown (seconds)',
  'pw.link.failback_seconds': 'Failback delay (seconds)',
  'pw.link.edge': 'Edge',
  'pw.link.state': 'Link state',
  'pw.link.eligible': 'Eligible',
  'pw.link.samples': 'Samples',
  'pw.link.current': 'Preferred edge',
  'pw.link.proposed': 'Proposed edge',
  'pw.link.original': 'Original preference',
  'pw.link.last': 'Last switch',
  'pw.link.until': 'Cooldown ends',
  'pw.link.observed': 'Last measurement',
  'pw.link.unknown': 'Unknown',
  'pw.link.watch': 'Watching',
  'pw.link.healthy': 'Healthy',
  'pw.link.degraded': 'Degraded',
  'pw.link.offline': 'Offline',
  'pw.link.no_preference': 'No preferred edge',
  'pw.link.resolver_offline': 'Resolver offline',
  'pw.link.insufficient_evidence': 'Waiting for fresh link samples',
  'pw.link.monitoring': 'Collecting evidence',
  'pw.link.no_healthy_alternative': 'No healthy alternative',
  'pw.link.cooldown': 'Switching paused during cooldown',
  'pw.link.recovering': 'Waiting for stable recovery',
  'pw.link.failover': 'Failover proposed',
  'pw.link.failback': 'Return to original edge proposed',
  'pw.link.switched': 'Switched to standby',
  'pw.link.returned': 'Returned to original edge',
  'pw.link.conflict': 'Preference changed during evaluation',
  'pw.link.delivery_pending': 'Preference saved, waiting for resolver acknowledgement',
  'pw.link.reconcile_failed': 'Check policy delivery to the resolver',

  // Tabs & Navigation
  'pw.tab_settings': 'PacketWay',
  'pw.tab_monitoring': 'PacketWay Monitoring',
  'pw.open_monitoring': 'Open PacketWay Monitoring',
  'pw.open_costs': 'Open Cost Forecast Dashboard',
  'pw.refresh': 'Refresh',
  'pw.save': 'Save',
  'pw.saving': 'Saving…',
  'pw.saved': 'Settings saved.',
  'pw.loading': 'Loading…',
  'pw.error_prefix': 'Request failed',
  'pw.superadmin_only': 'Superadministrator access is required.',
  'pw.unavailable': 'Unavailable',
  'pw.available': 'Available',
  'pw.enabled': 'Enabled',
  'pw.disabled': 'Disabled',
  'pw.none': '—',
  'pw.yes': 'Yes',
  'pw.no': 'No',
  'pw.unknown': 'Unknown',

  // B1 / B2 Routing & Country Affinity
  'pw.routing.title': 'Service quality routing & country affinity',
  'pw.routing.subtitle': 'Ranks eligible L7 edges per service using fresh application checks and keeps exit countries stable per client and service.',
  'pw.routing.enable': 'Enable service quality routing',
  'pw.routing.enable_hint': 'Starts in shadow mode by default. Disabling restores the previous preference and round-robin behavior.',
  'pw.routing.mode': 'Routing mode',
  'pw.routing.mode_shadow': 'Shadow (observe only)',
  'pw.routing.mode_active': 'Active (controlled switching)',
  'pw.routing.availability': 'Availability',
  'pw.routing.choices_title': 'Current and proposed edge choices',
  'pw.routing.choices_empty': 'No service routing choices available yet.',
  'pw.routing.unavailable_banner': 'Service routing is unavailable. Existing DNS routing policy remains authoritative and no automated switches are applied.',
  'pw.routing.col_service': 'Service',
  'pw.routing.col_group': 'Group',
  'pw.routing.col_resolver': 'Resolver',
  'pw.routing.col_current': 'Current edge',
  'pw.routing.col_proposed': 'Proposed edge',
  'pw.routing.col_samples': 'Samples',
  'pw.routing.col_evidence_age': 'Evidence age',
  'pw.routing.col_coverage': 'Coverage',
  'pw.routing.col_reason': 'Reason',
  'pw.routing.degraded': 'Degraded coverage',
  'pw.routing.normal': 'Normal',
  'pw.routing.switch_proposed': 'Switch proposed',
  'pw.routing.keep_current': 'Keep current',
  'pw.routing.affinity_title': 'Exit country affinity & operational limits (B2)',
  'pw.routing.precedence_title': 'Selection precedence',
  'pw.routing.precedence_body': '1) Access & bypass policy → 2) Eligible non-drained targets → 3) Explicit operator preferences → 4) Valid verified country lease → 5) B1 service quality ranking within that country.',
  'pw.routing.limitations_title': 'Shared resolver, NAT & changing IP limitations',
  'pw.routing.limitations_body': 'Without an authenticated client ID, affinity derives from a keyed digest of the normalized source IP plus service ID. Users behind carrier-grade NAT, shared upstream resolvers, or changing mobile IPs may share or rotate country leases. Unverified outbound countries are excluded from strict country selection.',
  'pw.routing.failover_title': 'Regional outage behavior',
  'pw.routing.failover_body': 'Operators can choose whether losing all verified candidates in a leased country permits country fallback or returns a temporary failure. Disabling affinity invalidates affinity leases only.',

  // B3 Daily Usage & Cost Forecast
  'pw.costs.title': 'Daily usage & monthly cost forecast',
  'pw.costs.subtitle': 'Reconciled per-provider billable bytes, month-to-date totals, remaining allowance, and 7-day projected cycle cost.',
  'pw.costs.enable': 'Enable cost forecasts',
  'pw.costs.enable_hint': 'Opt-in only. Disabling cost forecasts leaves raw traffic analytics unchanged.',
  'pw.costs.unavailable_banner': 'Cost forecasts are currently unavailable. Raw traffic analytics remain unaffected.',
  'pw.costs.budget_alert_title': 'Budget alert',
  'pw.costs.budget_alert_body': 'Projected cycle cost for {provider} ({path}) meets or exceeds the configured budget ({charge} {currency}).',
  'pw.costs.provider': 'Provider',
  'pw.costs.path': 'Path',
  'pw.costs.currency': 'Currency',
  'pw.costs.cycle_start': 'Cycle start',
  'pw.costs.mtd_actual': 'Month-to-date (complete + today)',
  'pw.costs.today_partial': 'Today (partial)',
  'pw.costs.projected_total': 'Projected cycle total',
  'pw.costs.remaining_allowance': 'Remaining allowance',
  'pw.costs.projected_charge': 'Projected cycle charge',
  'pw.costs.tariff_unavailable': 'Forecast unavailable',
  'pw.costs.currency_note': 'Totals are displayed strictly per currency and are never summed across currencies.',
  'pw.costs.daily_title': 'Daily actuals',
  'pw.costs.daily_empty': 'No reconciled daily usage records available.',
  'pw.costs.col_day': 'Day',
  'pw.costs.col_provider': 'Provider / Path',
  'pw.costs.col_bytes': 'Billable usage',
  'pw.costs.col_status': 'Status',
  'pw.costs.day_complete': 'Complete',
  'pw.costs.day_partial': 'Today (partial)',
  'pw.costs.forecasts_empty': 'No provider tariffs or forecasts configured.',

  // B4 Public Service Status & B5 User Reports Settings
  'pw.reports.settings_title': 'Public status page & user reports (B4 / B5)',
  'pw.reports.settings_subtitle': 'Opt-in public service status publication and moderated website/game issue reporting.',
  'pw.reports.status_enable': 'Publish opt-in public status page',
  'pw.reports.status_enable_hint': 'Exposes read-only GET /public/status and /public/ with only public labels, state, last observation, coverage, and approved maintenance notices. Admin status remains authenticated; topology, client data, and raw errors are excluded.',
  'pw.reports.status_url': 'Public status endpoints',
  'pw.reports.title_en': 'Public page title (English)',
  'pw.reports.title_fa': 'Public page title (Persian)',
  'pw.reports.snapshot_ttl': 'Snapshot cache TTL (seconds)',
  'pw.reports.snapshot_ttl_hint': 'Client-side snapshot expiry ensures an offline panel cannot leave a permanent green result.',
  'pw.reports.dedup_window': 'Deduplication window (minutes)',
  'pw.reports.dedup_window_hint': 'Groups duplicate reports matching service, symptom, and time window.',
  'pw.reports.intake_enable': 'Accept public website & game reports',
  'pw.reports.intake_enable_hint': 'Enables POST /public/reports beside the public status page. Closing intake stops new submissions while preserving the private review queue.',
  'pw.reports.retention_days': 'Report deletion deadline (days)',
  'pw.reports.retention_hint': 'Private reports are automatically expired after this retention period.',
  'pw.reports.preview_title': 'Public status snapshot preview',
  'pw.reports.overall_state': 'Overall state',
  'pw.reports.health_healthy': 'Healthy',
  'pw.reports.health_degraded': 'Degraded',
  'pw.reports.health_down': 'Down',
  'pw.reports.health_unknown': 'Unknown',
  'pw.reports.cov_full': 'Full coverage',
  'pw.reports.cov_partial': 'Partial coverage',
  'pw.reports.cov_none': 'No coverage',
  'pw.reports.services_count': '{n} published services',
  'pw.reports.maint_count': '{n} maintenance notices',

  // B5 Authenticated Queue & Private Incidents
  'pw.queue.title': 'User website & game reports queue',
  'pw.queue.subtitle': 'Deduplicated user-submitted issue reports. Submissions never launch probes, edit routing, or publish incidents automatically.',
  'pw.queue.intake_open': 'Public intake open',
  'pw.queue.intake_closed': 'Public intake closed (private queue preserved)',
  'pw.queue.purge_expired': 'Purge expired',
  'pw.queue.purged': 'Removed {n} expired report(s).',
  'pw.queue.filter_state': 'Filter by status',
  'pw.queue.filter_all': 'All states',
  'pw.queue.search': 'Search service, hostname, or receipt…',
  'pw.queue.search_aria': 'Search reports by service, hostname, or receipt',
  'pw.queue.empty': 'No reports match the current filter.',
  'pw.queue.unavailable': 'Reports queue is currently unavailable.',
  'pw.queue.state_new': 'New',
  'pw.queue.state_investigating': 'Investigating',
  'pw.queue.state_resolved': 'Resolved',
  'pw.queue.state_dismissed': 'Dismissed',
  'pw.queue.state_open': 'Open',
  'pw.queue.symptom_unreachable': 'Unreachable',
  'pw.queue.symptom_slow': 'Slow',
  'pw.queue.symptom_blocked': 'Blocked',
  'pw.queue.symptom_game_disconnect': 'Game disconnect',
  'pw.queue.symptom_dns_error': 'DNS error',
  'pw.queue.symptom_other': 'Other',
  'pw.queue.device_mobile': 'Mobile',
  'pw.queue.device_desktop': 'Desktop',
  'pw.queue.device_console': 'Console',
  'pw.queue.device_router': 'Router',
  'pw.queue.device_tv': 'TV',
  'pw.queue.device_other': 'Other',
  'pw.queue.receipt': 'Receipt',
  'pw.queue.incident': 'Incident',
  'pw.queue.incident_none': 'No incident',
  'pw.queue.incidents_title': 'Private incidents',
  'pw.queue.incidents_empty': 'No private incidents recorded.',
  'pw.queue.create_incident': 'Create incident',
  'pw.queue.incident_title_label': 'Incident title',
  'pw.queue.incident_title_placeholder': 'e.g. Streaming playback failures',
  'pw.queue.incident_created': 'Private incident created.',
  'pw.queue.reports_count': '{n} reports',
  'pw.queue.submissions_count': '{n} submissions',
  'pw.queue.symptom': 'Symptom',
  'pw.queue.notes': 'User note',
  'pw.queue.review_note': 'Review note',
  'pw.queue.review_note_placeholder': 'Internal triage note…',
  'pw.queue.approx_time': 'Approximate time',
  'pw.queue.isp': 'ISP',
  'pw.queue.device': 'Device class',
  'pw.queue.submitted_at': 'Submitted',
  'pw.queue.expires_at': 'Deletes at',
  'pw.queue.set_state': 'Status',
  'pw.queue.link_incident': 'Incident link',
  'pw.queue.state_updated': 'Report updated.',
  'pw.queue.m6_evidence': 'M6 Domain evidence',
  'pw.queue.m5_preview': 'M5 Policy preview',
  'pw.queue.safety_note': 'Review actions are operator-only. User submissions cannot launch probes, change routing, or publish incidents.',
  'pw.queue.no_hostname': 'No exact hostname for M5/M6 links',

  // Known backend reason codes
  'pw.config.hosts': 'Service hostnames by group',
  'pw.config.endpoint': 'Verified exit country endpoint (HTTPS)',
  'pw.config.affinity': 'Keep country stable',
  'pw.config.strict': 'Return SERVFAIL on regional outage',
  'pw.config.tariffs': 'Tariffs and daily provider samples',
  'pw.config.services': 'Published services',
  'pw.config.maintenance': 'Maintenance notices',
  'pw.reason.health_unavailable': 'No fresh application checks',
  'pw.reason.waiting_for_evidence': 'Waiting for three complete windows',
  'pw.reason.confirmed_failure': 'Confirmed failure',
  'pw.reason.operator_preference': 'Operator preference',
  'pw.reason.forecast_disabled': 'Cost forecasts are disabled in settings.',
  'pw.reason.provider_reconciliation_unavailable': 'Provider/path usage has not been reconciled against provider samples yet.',
  'pw.reason.insufficient_coverage': 'Insufficient complete-day coverage in the current billing cycle.',
  'pw.reason.tariff_changed_during_cycle': 'Tariff changed during the active billing cycle; forecast unavailable until next cycle.',
  'pw.reason.missing_tariff': 'No effective tariff is configured for this provider/path.',
  'pw.reason.routing_unavailable': 'Service routing and country affinity dependencies are not connected yet.',
  'pw.reason.insufficient_evidence': 'Insufficient fresh observations to propose a switch.',
  'pw.reason.stale_evidence': 'Evidence is stale; keeping current edge selection.',
  'pw.reason.cooldown': 'Edge switch is in cooldown window.',
  'pw.reason.sustained_advantage': 'Sustained advantage observed across required windows.',
  'pw.reason.unhealthy_edge': 'Current edge confirmed unhealthy with healthy alternative available.',
  'pw.reason.all_unhealthy': 'All eligible non-drained edges are unhealthy (degraded coverage).',
  'pw.reason.all_drained': 'All edges have been drained.',
  'pw.reason.single_eligible_edge': 'Only one edge is eligible for routing.',
};

export const packetwayFa: Record<string, string> = {
  'pw.link.title': 'کیفیت لبه‌های DNS',
  'pw.link.help': 'پایش فعال DNS را روشن و مسیرهای اصلی و پشتیبان هر حل‌کننده را اضافه کنید. هر دقیقه سه تبادل TLS در هر مسیر اندازه‌گیری می‌شود. در حالت مشاهده، اولویت‌ها تغییر نمی‌کنند.',
  'pw.link.settings': 'تنظیم پایش مسیر',
  'pw.link.limits': 'هر دقیقه یک بازه است. معیارها برای آخرین بازه‌های تشخیص افت محاسبه می‌شوند. نوسان برابر اختلاف صدک ۹۵ و میانهٔ تأخیر است. برای بازیابی، هر سه معیار باید حداکثر ۷۵٪ حد خود باشند.',
  'pw.link.mode': 'حالت',
  'pw.link.off': 'خاموش',
  'pw.link.observe': 'فقط مشاهده',
  'pw.link.auto': 'تغییر خودکار لبه',
  'pw.link.confirm': 'این گزینه می‌تواند لبهٔ ترجیحی هر گره DNS تحت پایش را تغییر دهد و سپس اولویت اصلی را بازگرداند. ابتدا هر دو مسیر را در حالت مشاهده بررسی کنید.',
  'pw.link.p95_ms': 'تأخیر صدک ۹۵ (میلی‌ثانیه)',
  'pw.link.jitter_ms': 'نوسان (میلی‌ثانیه)',
  'pw.link.error_percent': 'خطا (٪)',
  'pw.link.min_samples': 'حداقل نمونه‌ها',
  'pw.link.bad_windows': 'بازه‌های بد',
  'pw.link.good_windows': 'بازه‌های بازیابی',
  'pw.link.cooldown_seconds': 'وقفه بین تغییرات (ثانیه)',
  'pw.link.failback_seconds': 'تأخیر بازگشت (ثانیه)',
  'pw.link.edge': 'لبه',
  'pw.link.state': 'وضعیت مسیر',
  'pw.link.eligible': 'واجد شرایط',
  'pw.link.samples': 'نمونه‌ها',
  'pw.link.current': 'لبهٔ ترجیحی',
  'pw.link.proposed': 'لبهٔ پیشنهادی',
  'pw.link.original': 'اولویت اصلی',
  'pw.link.last': 'آخرین تغییر',
  'pw.link.until': 'پایان وقفه',
  'pw.link.observed': 'آخرین اندازه‌گیری',
  'pw.link.unknown': 'نامشخص',
  'pw.link.watch': 'در حال پایش',
  'pw.link.healthy': 'سالم',
  'pw.link.degraded': 'افت کیفیت',
  'pw.link.offline': 'قطع',
  'pw.link.no_preference': 'لبهٔ ترجیحی تعیین نشده',
  'pw.link.resolver_offline': 'حل‌کننده قطع است',
  'pw.link.insufficient_evidence': 'در انتظار نمونه‌های تازهٔ مسیر',
  'pw.link.monitoring': 'در حال گردآوری شواهد',
  'pw.link.no_healthy_alternative': 'لبهٔ جایگزین سالم نیست',
  'pw.link.cooldown': 'تغییر لبه تا پایان وقفه متوقف است',
  'pw.link.recovering': 'در انتظار بازیابی پایدار',
  'pw.link.failover': 'پیشنهاد تغییر لبه',
  'pw.link.failback': 'پیشنهاد بازگشت به لبهٔ اصلی',
  'pw.link.switched': 'انتقال به پشتیبان انجام شد',
  'pw.link.returned': 'بازگشت به لبهٔ اصلی انجام شد',
  'pw.link.conflict': 'اولویت هنگام ارزیابی تغییر کرد',
  'pw.link.delivery_pending': 'اولویت ذخیره شد، در انتظار تأیید حل‌کننده',
  'pw.link.reconcile_failed': 'ارسال سیاست به حل‌کننده را بررسی کنید',

  // Tabs & Navigation
  'pw.tab_settings': 'پکت‌وی',
  'pw.tab_monitoring': 'پایش پکت‌وی',
  'pw.open_monitoring': 'باز کردن پایش پکت‌وی',
  'pw.open_costs': 'باز کردن داشبورد پیش‌بینی هزینه',
  'pw.refresh': 'بازخوانی',
  'pw.save': 'ذخیره',
  'pw.saving': 'در حال ذخیره…',
  'pw.saved': 'تنظیمات ذخیره شد.',
  'pw.loading': 'در حال بارگذاری…',
  'pw.error_prefix': 'درخواست ناموفق بود',
  'pw.superadmin_only': 'دسترسی مدیر ارشد لازم است.',
  'pw.unavailable': 'در دسترس نیست',
  'pw.available': 'در دسترس',
  'pw.enabled': 'فعال',
  'pw.disabled': 'غیرفعال',
  'pw.none': '—',
  'pw.yes': 'بله',
  'pw.no': 'خیر',
  'pw.unknown': 'نامشخص',

  // B1 / B2 Routing & Country Affinity
  'pw.routing.title': 'مسیریابی مبتنی بر کیفیت سرویس و ثبات کشور خروجی',
  'pw.routing.subtitle': 'لبه‌های مجاز لایهٔ هفت را برای هر سرویس بر اساس بررسی‌های تازه رتبه‌بندی می‌کند و کشور خروجی را برای هر کاربر و سرویس پایدار نگه می‌دارد.',
  'pw.routing.enable': 'فعال‌سازی مسیریابی کیفیت سرویس',
  'pw.routing.enable_hint': 'به‌صورت پیش‌فرض در حالت سایه شروع می‌شود. غیرفعال‌سازی، ترجیح قبلی و رفتار نوبتی (round-robin) را بازمی‌گرداند.',
  'pw.routing.mode': 'حالت مسیریابی',
  'pw.routing.mode_shadow': 'سایه (فقط مشاهده)',
  'pw.routing.mode_active': 'فعال (جابه‌جایی کنترل‌شده)',
  'pw.routing.availability': 'وضعیت دسترسی',
  'pw.routing.choices_title': 'انتخاب فعلی و پیشنهادی لبه‌ها',
  'pw.routing.choices_empty': 'هنوز انتخاب مسیریابی سرویسی ثبت نشده است.',
  'pw.routing.unavailable_banner': 'مسیریابی کیفیت سرویس در دسترس نیست. سیاست فعلی DNS همچنان معتبر است و هیچ جابه‌جایی خودکاری اعمال نمی‌شود.',
  'pw.routing.col_service': 'سرویس',
  'pw.routing.col_group': 'گروه',
  'pw.routing.col_resolver': 'حل‌کننده (Resolver)',
  'pw.routing.col_current': 'لبهٔ فعلی',
  'pw.routing.col_proposed': 'لبهٔ پیشنهادی',
  'pw.routing.col_samples': 'تعداد نمونه',
  'pw.routing.col_evidence_age': 'عمر شواهد',
  'pw.routing.col_coverage': 'پوشش',
  'pw.routing.col_reason': 'دلیل',
  'pw.routing.degraded': 'پوشش تنزل‌یافته',
  'pw.routing.normal': 'عادی',
  'pw.routing.switch_proposed': 'پیشنهاد جابه‌جایی',
  'pw.routing.keep_current': 'حفظ فعلی',
  'pw.routing.affinity_title': 'ثبات کشور خروجی و محدودیت‌های عملیاتی (B2)',
  'pw.routing.precedence_title': 'اولویت انتخاب مسیر',
  'pw.routing.precedence_body': '۱) سیاست دسترسی و عبور مستقیم ← ۲) لبه‌های مجاز و غیرتخلیه‌شده ← ۳) ترجیح صریح مدیر ← ۴) اجارهٔ معتبر کشور تأییدشده ← ۵) رتبه‌بندی کیفیت سرویس B1 در همان کشور.',
  'pw.routing.limitations_title': 'محدودیت‌های حل‌کنندهٔ مشترک، NAT و تغییر IP',
  'pw.routing.limitations_body': 'در نبود شناسهٔ احرازهویت‌شدهٔ کاربر، وابستگی کشور از چکیدهٔ کلیددار نشانی IP مبدأ نرمال‌شده و شناسهٔ سرویس ساخته می‌شود. کاربران پشت NAT اپراتور، حل‌کننده‌های مشترک یا IPهای متغیر موبایل ممکن است اجارهٔ کشور مشترک یا متغیر داشته باشند. مسیرهای بدون تأیید کشور خروجی از انتخاب سخت‌گیرانهٔ کشور حذف می‌شوند.',
  'pw.routing.failover_title': 'رفتار هنگام قطعی منطقه‌ای',
  'pw.routing.failover_body': 'مدیر می‌تواند تعیین کند که با از دست رفتن تمام گزینه‌های تأییدشدهٔ یک کشور، جابه‌جایی به کشور دیگر مجاز باشد یا خطای موقت بازگردانده شود. غیرفعال‌سازی، فقط رکوردهای وابستگی کشور را باطل می‌کند.',

  // B3 Daily Usage & Cost Forecast
  'pw.costs.title': 'مصرف روزانه و پیش‌بینی هزینهٔ ماهانه',
  'pw.costs.subtitle': 'حجم قابل‌صورت‌حساب تطبیق‌یافته به تفکیک ارائه‌دهنده، مجموع از ابتدای دوره، حجم باقی‌مانده و پیش‌بینی هزینهٔ دوره بر اساس میانگین ۷ روز کامل.',
  'pw.costs.enable': 'فعال‌سازی پیش‌بینی هزینه',
  'pw.costs.enable_hint': 'اختیاری است. غیرفعال کردن پیش‌بینی هزینه، آمار خام ترافیک را بدون تغییر نگه می‌دارد.',
  'pw.costs.unavailable_banner': 'پیش‌بینی هزینه در حال حاضر در دسترس نیست. آمار خام ترافیک بدون تغییر نمایش داده می‌شود.',
  'pw.costs.budget_alert_title': 'هشدار بودجه',
  'pw.costs.budget_alert_body': 'هزینهٔ پیش‌بینی‌شدهٔ دوره برای {provider} ({path}) به سقف بودجه رسیده یا از آن فراتر رفته است ({charge} {currency}).',
  'pw.costs.provider': 'ارائه‌دهنده',
  'pw.costs.path': 'مسیر',
  'pw.costs.currency': 'ارز',
  'pw.costs.cycle_start': 'شروع دوره',
  'pw.costs.mtd_actual': 'مصرف از ابتدای دوره (روزهای کامل + امروز)',
  'pw.costs.today_partial': 'مصرف امروز (ناقص)',
  'pw.costs.projected_total': 'پیش‌بینی کل دوره',
  'pw.costs.remaining_allowance': 'سهمیهٔ باقی‌مانده',
  'pw.costs.projected_charge': 'هزینهٔ پیش‌بینی‌شدهٔ دوره',
  'pw.costs.tariff_unavailable': 'پیش‌بینی در دسترس نیست',
  'pw.costs.currency_note': 'مبالغ به‌صورت کاملاً جداگانه برای هر ارز نمایش داده می‌شوند و هرگز با هم جمع نمی‌شوند.',
  'pw.costs.daily_title': 'مصرف واقعی روزانه',
  'pw.costs.daily_empty': 'رکورد مصرف روزانهٔ تطبیق‌یافته‌ای موجود نیست.',
  'pw.costs.col_day': 'روز',
  'pw.costs.col_provider': 'ارائه‌دهنده / مسیر',
  'pw.costs.col_bytes': 'مصرف قابل‌محاسبه',
  'pw.costs.col_status': 'وضعیت',
  'pw.costs.day_complete': 'کامل',
  'pw.costs.day_partial': 'امروز (ناقص)',
  'pw.costs.forecasts_empty': 'هیچ تعرفه یا پیش‌بینی ارائه‌دهنده‌ای پیکربندی نشده است.',

  // B4 Public Service Status & B5 User Reports Settings
  'pw.reports.settings_title': 'صفحهٔ عمومی وضعیت سرویس و گزارش‌های کاربران (B4 / B5)',
  'pw.reports.settings_subtitle': 'انتشار اختیاری وضعیت عمومی سرویس‌ها و دریافت و بررسی گزارش‌های اختلال وب‌سایت و بازی.',
  'pw.reports.status_enable': 'انتشار صفحهٔ عمومی وضعیت سرویس',
  'pw.reports.status_enable_hint': 'مسیرهای فقط‌خواندنی GET /public/status و /public/ را صرفاً با برچسب عمومی، وضعیت، آخرین مشاهده، پوشش و اعلان‌های نگهداری تأییدشده منتشر می‌کند. مسیر وضعیت مدیر همچنان احرازهویت‌شده می‌ماند و توپولوژی، دادهٔ کاربر و خطاهای خام منتشر نمی‌شوند.',
  'pw.reports.status_url': 'نشانی‌های وضعیت عمومی',
  'pw.reports.title_en': 'عنوان صفحهٔ عمومی (انگلیسی)',
  'pw.reports.title_fa': 'عنوان صفحهٔ عمومی (فارسی)',
  'pw.reports.snapshot_ttl': 'اعتبار کش اسنپ‌شات (ثانیه)',
  'pw.reports.snapshot_ttl_hint': 'انقضای سمت کلاینت مانع از آن می‌شود که پنل آفلاین وضعیت سبز دائمی نمایش دهد.',
  'pw.reports.dedup_window': 'پنجرهٔ یکتاسازی گزارش (دقیقه)',
  'pw.reports.dedup_window_hint': 'گزارش‌های تکراری هم‌سرویس، هم‌نشانه و هم‌بازه را گروه‌بندی می‌کند.',
  'pw.reports.intake_enable': 'پذیرش گزارش‌های عمومی وب‌سایت و بازی',
  'pw.reports.intake_enable_hint': 'مسیر POST /public/reports را در کنار صفحهٔ وضعیت عمومی فعال می‌کند. بستن دریافت گزارش، صف بررسی خصوصی موجود را حفظ می‌کند.',
  'pw.reports.retention_days': 'مهلت حذف خودکار گزارش‌ها (روز)',
  'pw.reports.retention_hint': 'گزارش‌های خصوصی پس از پایان این دوره به‌طور خودکار منقضی و حذف می‌شوند.',
  'pw.reports.preview_title': 'پیش‌نمایش اسنپ‌شات وضعیت عمومی',
  'pw.reports.overall_state': 'وضعیت کلی',
  'pw.reports.health_healthy': 'سالم',
  'pw.reports.health_degraded': 'دارای اختلال',
  'pw.reports.health_down': 'قطع',
  'pw.reports.health_unknown': 'نامشخص',
  'pw.reports.cov_full': 'پوشش کامل',
  'pw.reports.cov_partial': 'پوشش ناقص',
  'pw.reports.cov_none': 'بدون پوشش',
  'pw.reports.services_count': '{n} سرویس منتشرشده',
  'pw.reports.maint_count': '{n} اعلان نگهداری',

  // B5 Authenticated Queue & Private Incidents
  'pw.queue.title': 'صف بررسی گزارش‌های وب‌سایت و بازی کاربران',
  'pw.queue.subtitle': 'گزارش‌های یکتاسازی‌شدهٔ کاربران. ثبت گزارش هرگز به‌طور خودکار آزمون اجرا نمی‌کند، مسیریابی را تغییر نمی‌دهد و رخداد منتشر نمی‌کند.',
  'pw.queue.intake_open': 'دریافت عمومی باز است',
  'pw.queue.intake_closed': 'دریافت عمومی بسته است (صف خصوصی حفظ شده)',
  'pw.queue.purge_expired': 'پاک‌سازی منقضی‌شده‌ها',
  'pw.queue.purged': 'تعداد {n} گزارش منقضی‌شده حذف شد.',
  'pw.queue.filter_state': 'فیلتر بر اساس وضعیت',
  'pw.queue.filter_all': 'همهٔ وضعیت‌ها',
  'pw.queue.search': 'جستجوی سرویس، نام میزبان یا کد پیگیری…',
  'pw.queue.search_aria': 'جستجوی گزارش‌ها بر اساس سرویس، نام میزبان یا کد پیگیری',
  'pw.queue.empty': 'گزارشی مطابق فیلتر فعلی یافت نشد.',
  'pw.queue.unavailable': 'صف گزارش‌ها در حال حاضر در دسترس نیست.',
  'pw.queue.state_new': 'جدید',
  'pw.queue.state_investigating': 'در حال بررسی',
  'pw.queue.state_resolved': 'رفع‌شده',
  'pw.queue.state_dismissed': 'ردشده',
  'pw.queue.state_open': 'باز',
  'pw.queue.symptom_unreachable': 'غیرقابل دسترس',
  'pw.queue.symptom_slow': 'کندی',
  'pw.queue.symptom_blocked': 'مسدودشده',
  'pw.queue.symptom_game_disconnect': 'قطعی بازی',
  'pw.queue.symptom_dns_error': 'خطای DNS',
  'pw.queue.symptom_other': 'سایر',
  'pw.queue.device_mobile': 'موبایل',
  'pw.queue.device_desktop': 'دسکتاپ',
  'pw.queue.device_console': 'کنسول',
  'pw.queue.device_router': 'روتر',
  'pw.queue.device_tv': 'تلویزیون',
  'pw.queue.device_other': 'سایر',
  'pw.queue.receipt': 'کد پیگیری',
  'pw.queue.incident': 'رخداد',
  'pw.queue.incident_none': 'بدون رخداد',
  'pw.queue.incidents_title': 'رخدادهای خصوصی',
  'pw.queue.incidents_empty': 'رخداد خصوصی ثبت نشده است.',
  'pw.queue.create_incident': 'ایجاد رخداد',
  'pw.queue.incident_title_label': 'عنوان رخداد',
  'pw.queue.incident_title_placeholder': 'مثلاً: اختلال پخش استریم',
  'pw.queue.incident_created': 'رخداد خصوصی ایجاد شد.',
  'pw.queue.reports_count': '{n} گزارش',
  'pw.queue.submissions_count': '{n} ارسال',
  'pw.queue.symptom': 'نشانهٔ مشکل',
  'pw.queue.notes': 'یادداشت کاربر',
  'pw.queue.review_note': 'یادداشت بررسی',
  'pw.queue.review_note_placeholder': 'یادداشت داخلی بررسی…',
  'pw.queue.approx_time': 'زمان تقریبی',
  'pw.queue.isp': 'ارائه‌دهندهٔ اینترنت',
  'pw.queue.device': 'ردهٔ دستگاه',
  'pw.queue.submitted_at': 'زمان ثبت',
  'pw.queue.expires_at': 'زمان حذف',
  'pw.queue.set_state': 'وضعیت',
  'pw.queue.link_incident': 'پیوند رخداد',
  'pw.queue.state_updated': 'گزارش به‌روزرسانی شد.',
  'pw.queue.m6_evidence': 'شواهد دامنه (M6)',
  'pw.queue.m5_preview': 'پیش‌نمایش سیاست (M5)',
  'pw.queue.safety_note': 'اقدامات بررسی فقط توسط مدیر احرازهویت‌شده انجام می‌شود. ارسال گزارش کاربر نمی‌تواند آزمون اجرا کند، مسیریابی را ویرایش کند یا رخداد منتشر نماید.',
  'pw.queue.no_hostname': 'نام میزبان دقیق برای پیوند M5/M6 موجود نیست',

  // Known backend reason codes
  'pw.config.hosts': 'دامنه‌های هر سرویس به تفکیک گروه',
  'pw.config.endpoint': 'نشانی HTTPS تأیید کشور خروجی',
  'pw.config.affinity': 'ثبات کشور خروجی',
  'pw.config.strict': 'بازگرداندن SERVFAIL هنگام قطعی منطقه',
  'pw.config.tariffs': 'تعرفه و نمونه‌های روزانهٔ ارائه‌دهنده',
  'pw.config.services': 'سرویس‌های عمومی',
  'pw.config.maintenance': 'اعلان‌های نگهداری',
  'pw.reason.health_unavailable': 'آزمون تازهٔ سرویس در دسترس نیست',
  'pw.reason.waiting_for_evidence': 'در انتظار سه بازهٔ کامل',
  'pw.reason.confirmed_failure': 'خرابی تأیید شده',
  'pw.reason.operator_preference': 'اولویت مدیر',
  'pw.reason.forecast_disabled': 'پیش‌بینی هزینه در تنظیمات غیرفعال است.',
  'pw.reason.provider_reconciliation_unavailable': 'مصرف ارائه‌دهنده/مسیر هنوز با نمونه‌های ارائه‌دهنده تطبیق داده نشده است.',
  'pw.reason.insufficient_coverage': 'پوشش روزهای کامل در دورهٔ صورت‌حساب فعلی کافی نیست.',
  'pw.reason.tariff_changed_during_cycle': 'تعرفه در میانهٔ دورهٔ فعال تغییر کرده است؛ پیش‌بینی تا دورهٔ بعد در دسترس نیست.',
  'pw.reason.missing_tariff': 'تعرفهٔ معتبری برای این ارائه‌دهنده/مسیر تنظیم نشده است.',
  'pw.reason.routing_unavailable': 'وابستگی‌های مسیریابی سرویس و ثبات کشور هنوز متصل نشده‌اند.',
  'pw.reason.insufficient_evidence': 'شواهد تازه برای پیشنهاد تغییر کافی نیست.',
  'pw.reason.stale_evidence': 'شواهد قدیمی هستند؛ انتخاب لبهٔ فعلی حفظ می‌شود.',
  'pw.reason.cooldown': 'تغییر لبه در بازهٔ انتظار (cooldown) قرار دارد.',
  'pw.reason.sustained_advantage': 'برتری پایدار در پنجره‌های الزامی مشاهده شده است.',
  'pw.reason.unhealthy_edge': 'ناسالم بودن لبهٔ فعلی تأیید شده و جایگزین سالم در دسترس است.',
  'pw.reason.all_unhealthy': 'تمام لبه‌های مجاز و غیرتخلیه‌شده ناسالم هستند (پوشش تنزل‌یافته).',
  'pw.reason.all_drained': 'همهٔ لبه‌ها تخلیه شده‌اند.',
  'pw.reason.single_eligible_edge': 'فقط یک لبه برای مسیریابی واجد شرایط است.',
};

const dictionaries: Record<Lang, Record<string, string>> = {
  en: packetwayEn,
  fa: packetwayFa,
};

export function pwt(key: string, vars?: Record<string, string | number>, lang?: Lang): string {
  const active = lang ?? getLang();
  let out = dictionaries[active]?.[key] ?? packetwayEn[key] ?? key;
  if (vars) {
    for (const k of Object.keys(vars)) {
      out = out.split('{' + k + '}').join(String(vars[k]));
    }
  }
  return out;
}

export function pwReason(raw?: string, lang?: Lang): string {
  if (!raw) return '';
  const trimmed = raw.trim();
  const normalized = trimmed.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
  const key = 'pw.reason.' + normalized;
  const active = lang ?? getLang();
  if (dictionaries[active]?.[key]) return dictionaries[active][key];
  if (trimmed.toLowerCase().includes('not connected')) {
    return pwt('pw.reason.routing_unavailable', undefined, active);
  }
  return trimmed;
}

export function pwSymptomLabel(raw?: string, lang?: Lang): string {
  if (!raw) return pwt('pw.none', undefined, lang);
  const k = 'pw.queue.symptom_' + raw.trim().toLowerCase();
  const active = lang ?? getLang();
  return dictionaries[active]?.[k] ?? raw;
}

export function pwDeviceLabel(raw?: string, lang?: Lang): string {
  if (!raw) return '';
  const k = 'pw.queue.device_' + raw.trim().toLowerCase();
  const active = lang ?? getLang();
  return dictionaries[active]?.[k] ?? raw;
}

export function pwFormatTime(value?: string | number | null, lang?: Lang): string {
  if (value === undefined || value === null || value === '') return pwt('pw.none', undefined, lang);
  const ms = typeof value === 'number' ? (value < 1e12 ? value * 1000 : value) : Date.parse(value);
  if (!Number.isFinite(ms)) return String(value);
  const active = lang ?? getLang();
  const locale = active === 'fa' ? 'fa-IR-u-ca-persian' : 'en-US';
  try {
    return new Intl.DateTimeFormat(locale, {
      year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
    }).format(new Date(ms));
  } catch {
    return new Date(ms).toISOString();
  }
}

export function pwEvidenceAge(value?: string | number | null, nowMs = Date.now(), lang?: Lang): string {
  if (value === undefined || value === null || value === '') return pwt('pw.none', undefined, lang);
  const ms = typeof value === 'number' ? (value < 1e12 ? value * 1000 : value) : Date.parse(value);
  if (!Number.isFinite(ms)) return String(value);
  const sec = Math.max(0, Math.floor((nowMs - ms) / 1000));
  const active = lang ?? getLang();
  if (active === 'fa') {
    if (sec < 60) return `${sec} ثانیه پیش`;
    if (sec < 3600) return `${Math.floor(sec / 60)} دقیقه پیش`;
    if (sec < 86400) return `${Math.floor(sec / 3600)} ساعت پیش`;
    return `${Math.floor(sec / 86400)} روز پیش`;
  }
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

export function applyPacketWayI18n(root: ParentNode = document): void {
  if (typeof document === 'undefined') return;
  root.querySelectorAll<HTMLElement>('[data-pw-i18n]').forEach(el => {
    const key = el.getAttribute('data-pw-i18n');
    if (key) el.textContent = pwt(key);
  });
  root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('[data-pw-placeholder]').forEach(el => {
    const key = el.getAttribute('data-pw-placeholder');
    if (key) el.placeholder = pwt(key);
  });
  root.querySelectorAll<HTMLElement>('[data-pw-aria]').forEach(el => {
    const key = el.getAttribute('data-pw-aria');
    if (key) el.setAttribute('aria-label', pwt(key));
  });
}

import { busy, isSuperadmin, post } from './common';
import { getLang } from './i18n';
import { probeStages } from './diagnostic-evidence';

type Probe = { latency_ms?: number };
type Result = { status: string; ir_result?: Probe; foreign_result?: Probe };
const tr = (en: string, fa: string) => getLang() === 'fa' ? fa : en;

function describe(probe?: Probe) {
  const stages = probeStages(probe);
  const label = (v: string) => v === 'unknown' ? '—' : v === 'pass' ? tr('OK','موفق') : v === 'fail' ? tr('Failed','خطا') : v;
  return ['DNS ' + label(stages.dns), 'TCP 443 ' + label(stages.tcp443), 'TLS ' + label(stages.tls),
    'HTTP ' + label(stages.http), probe?.latency_ms ? probe.latency_ms + ' ms' : '—'].join(' · ');
}

export function checkDirect(button: HTMLButtonElement, output: HTMLElement, host: string, statusLabel: (s:string) => string) {
  if (!isSuperadmin() || button.disabled) return;
  output.textContent = tr('Checking direct connectivity…','در حال بررسی اتصال مستقیم…');
  void busy(button, async () => {
    const result = await post<Result>('discovery/probe', { domain:host, save:false });
    if (!output.isConnected) return;
    output.replaceChildren();
    for (const text of [statusLabel(result.status), tr('Iran','ایران') + ' · ' + describe(result.ir_result),
      tr('Abroad','خارج') + ' · ' + describe(result.foreign_result),
      tr('Unsaved check. A dash means no confirmed measurement. HTTP 200 alone does not establish tunnel failure or justify bypass.',
        'این آزمون ذخیره نشد. خط تیره یعنی نتیجهٔ قطعی در دسترس نیست. پاسخ ۲۰۰ به‌تنهایی خرابی تونل یا مناسب بودن مسیر مستقیم را ثابت نمی‌کند.')]) {
      const line = document.createElement('span');
      line.style.display = 'block';
      line.textContent = text;
      output.append(line);
    }
  }).catch(() => { output.textContent = tr('Check failed. Try again.', 'آزمون ناموفق بود. دوباره تلاش کنید.'); });
}

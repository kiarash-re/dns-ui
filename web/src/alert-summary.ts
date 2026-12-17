/** Summarize saved alert configuration without exposing channel credentials. */
export function alertSummary(telegram: unknown, webhooks: unknown): {
  telegramEnabled: boolean | null;
  telegramEvents: string[];
  enabledHooks: number | null;
  totalHooks: number | null;
  webhookEvents: string[];
} {
  const record = (value: unknown): Record<string, unknown> | null =>
    value !== null && typeof value === 'object' && !Array.isArray(value)
      ? value as Record<string, unknown> : null;
  const tg = record(telegram);
  const telegramEnabled = typeof tg?.enabled === 'boolean' ? tg.enabled : null;
  const notify = record(tg?.notify);
  const telegramEvents = telegramEnabled && notify
    ? ['login', 'failed_login', 'node_down', 'cert_expiry'].filter(event => notify[event] === true)
    : [];

  let enabledHooks: number | null = null;
  let totalHooks: number | null = null;
  const events = new Set<string>();
  if (Array.isArray(webhooks)) {
    totalHooks = webhooks.length;
    enabledHooks = 0;
    for (const value of webhooks) {
      const hook = record(value);
      if (typeof hook?.enabled !== 'boolean') {
        enabledHooks = null;
        continue;
      }
      if (!hook.enabled) continue;
      if (enabledHooks !== null) enabledHooks++;
      if (Array.isArray(hook.events) && hook.events.every((event: unknown) => typeof event === 'string' && event.length > 0)) {
        if (hook.events.length === 0) events.add('*');
        else for (const event of hook.events) events.add(event);
      }
    }
  }
  return { telegramEnabled, telegramEvents, enabledHooks, totalHooks, webhookEvents: [...events] };
}

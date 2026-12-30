export interface WebhookAlertPayload {
  readonly source: 'scanner' | 'gateway';
  readonly title: string;
  readonly summary: string;
  readonly severity?: string;
}

export type AlertFetchFn = (input: string | URL, init?: RequestInit) => Promise<Response>;

/**
 * Sends a Slack & Discord compatible webhook alert (best-effort, non-throwing).
 */
export async function sendWebhookAlert(
  webhookUrl: string,
  alert: WebhookAlertPayload,
  fetchFn: AlertFetchFn = fetch,
): Promise<boolean> {
  let url: URL;
  try {
    url = new URL(webhookUrl);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;

  const text = `[FairShield ${alert.source.toUpperCase()}] ${alert.title}\n${alert.summary}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetchFn(url.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // Slack expects `text`; Discord expects `content` — sending both works on both platforms.
      body: JSON.stringify({ text, content: text }),
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

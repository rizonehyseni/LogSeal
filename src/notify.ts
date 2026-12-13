import { config } from "./config.js";

export interface Notification {
  type: "integrity.violation" | "threat.alert" | "threat.signal";
  // One line a person can read. Slack and Teams incoming webhooks show this field.
  text: string;
  [key: string]: unknown;
}

/**
 * Posts a JSON event to ALERT_WEBHOOK_URL (a Slack or Teams incoming webhook,
 * a SIEM HTTP collector, or any endpoint). Never throws: a broken webhook must
 * not stop sealing or checking.
 */
export async function notify(event: Notification): Promise<void> {
  if (!config.webhookUrl) return;
  try {
    const res = await fetch(config.webhookUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ source: "logseal", stream: config.streamName, time: new Date().toISOString(), ...event }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) console.error(`Webhook returned ${res.status} for ${event.type}`);
  } catch (err) {
    console.error(`Webhook failed for ${event.type}:`, (err as Error).message);
  }
}

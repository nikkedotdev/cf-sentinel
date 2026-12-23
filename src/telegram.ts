import type { Env } from "./types.ts";

const TG_API_BASE = "https://api.telegram.org";

export interface InlineKeyboardButton {
  text: string;
  callback_data: string;
}

export interface TelegramUpdate {
  update_id: number;
  message?: {
    message_id: number;
    from?: { id: number; username?: string };
    chat: { id: number };
    text?: string;
  };
  callback_query?: {
    id: string;
    from: { id: number; username?: string };
    message?: {
      message_id: number;
      chat: { id: number };
    };
    data?: string;
  };
}

export function escapeHtml(input: string): string {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function parseAllowedUsers(raw: string | undefined): Set<string> {
  if (!raw) return new Set();
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => /^\d+$/.test(s)),
  );
}

/**
 * Fail-closed allowlist check: if ALLOWED_TELEGRAM_USER_IDS is empty or unset,
 * every user is denied.
 */
export function isAllowedUser(env: Env, userId: number | undefined): boolean {
  if (userId === undefined) return false;
  const allowed = parseAllowedUsers(env.ALLOWED_TELEGRAM_USER_IDS);
  if (allowed.size === 0) return false;
  return allowed.has(String(userId));
}

export class TelegramClient {
  constructor(
    private readonly botToken: string,
    private readonly fetcher: typeof fetch = fetch.bind(globalThis),
  ) {}

  private async call(method: string, payload: Record<string, unknown>): Promise<void> {
    const res = await this.fetcher(`${TG_API_BASE}/bot${this.botToken}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const body = await res.text().catch(() => "");
      throw new Error(`Telegram ${method} failed (HTTP ${res.status}): ${body.slice(0, 200)}`);
    }
  }

  async sendMessage(
    chatId: string | number,
    htmlText: string,
    inlineKeyboard?: InlineKeyboardButton[][],
  ): Promise<void> {
    const payload: Record<string, unknown> = {
      chat_id: chatId,
      text: htmlText.slice(0, 4096),
      parse_mode: "HTML",
      disable_web_page_preview: true,
    };
    if (inlineKeyboard && inlineKeyboard.length > 0) {
      payload.reply_markup = { inline_keyboard: inlineKeyboard };
    }
    await this.call("sendMessage", payload);
  }

  async editMessageText(
    chatId: string | number,
    messageId: number,
    htmlText: string,
    inlineKeyboard?: InlineKeyboardButton[][],
  ): Promise<void> {
    const payload: Record<string, unknown> = {
      chat_id: chatId,
      message_id: messageId,
      text: htmlText.slice(0, 4096),
      parse_mode: "HTML",
      disable_web_page_preview: true,
    };
    payload.reply_markup = { inline_keyboard: inlineKeyboard ?? [] };
    await this.call("editMessageText", payload);
  }

  async answerCallbackQuery(
    callbackQueryId: string,
    text?: string,
    showAlert = false,
  ): Promise<void> {
    const payload: Record<string, unknown> = {
      callback_query_id: callbackQueryId,
      show_alert: showAlert,
    };
    if (text) payload.text = text.slice(0, 200);
    await this.call("answerCallbackQuery", payload);
  }
}

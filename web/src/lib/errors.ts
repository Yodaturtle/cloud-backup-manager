import { ApiError } from "./api";
import type { Translate } from "./i18n";

/** Human readable, translated message for an error. */
export function errorMessage(e: unknown, t: Translate, tryT: (k: string) => string | undefined): string {
  if (e instanceof ApiError) {
    const text = tryT("error." + e.code) ?? e.message;
    return e.errorId ? `${text} (${t("common.error_id")}: ${e.errorId})` : text;
  }
  if (e instanceof DOMException && e.name === "NotAllowedError") return t("error.PASSKEY_CANCELLED");
  if (e instanceof TypeError) return t("error.NETWORK");
  return t("error.UNKNOWN");
}

export function fieldErrors(e: unknown): Record<string, string> {
  return e instanceof ApiError ? e.fields : {};
}

import 'dotenv/config';

// LOG_LEVEL=debug restores the per-message lines. At hundreds of messages per
// second those lines cost more than the messages, so they are off by default.
const debugEnabled = (process.env.LOG_LEVEL || 'info').toLowerCase() === 'debug';

/** Log a per-message detail. Takes a function so the text is only built when it is shown. */
export function debug(message: () => string): void {
  if (debugEnabled) {
    console.log(message());
  }
}

/** Make a client-supplied value fit on one log line. */
export function printable(value: unknown, maxLength = 120): string {
  // Objects can come from client JSON, and turning those into text can fail
  const text = typeof value === 'object' && value !== null ? `[${typeof value}]` : String(value ?? '');
  const clipped = text.length > maxLength ? `${text.slice(0, maxLength)}…(${text.length})` : text;
  // Control and format characters, and Unicode line separators
  return clipped.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '?');
}

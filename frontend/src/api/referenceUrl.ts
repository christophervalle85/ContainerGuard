/** An https address that is safe to use as a link, or null. */
export function safeHttpsUrl(value: unknown): string | null {
  // Printable ASCII only: spaces and control characters can disguise an address.
  if (
    typeof value !== 'string' ||
    value.length > 2048 ||
    !/^https:\/\/[\x21-\x7e]+$/i.test(value) ||
    !URL.canParse(value)
  )
    return null;
  const url = new URL(value);
  return url.hostname && !url.username && !url.password ? value : null;
}

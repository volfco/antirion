/**
 * A stored URL that is safe to put in an `href`: an absolute `http:`/`https:` URL or a
 * root-relative path. Anything else (`javascript:`, `data:`, a protocol-relative `//host`, …)
 * returns `null`, so a stored value can never turn a console link into script execution in the
 * console's origin.
 */
export function safeHref(url: string | null | undefined): string | null {
  if (!url) return null;
  const value = url.trim();
  if (!value) return null;
  if (/^https?:\/\//i.test(value)) return value;
  if (value.startsWith('/') && !value.startsWith('//')) return value;
  return null;
}

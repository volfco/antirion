import { describe, expect, it } from 'vitest';

import { safeHref } from '../safe-url';

describe('safeHref', () => {
  it('allows http(s) and root-relative URLs', () => {
    expect(safeHref('https://runbooks.example/latency')).toBe('https://runbooks.example/latency');
    expect(safeHref('http://localhost:3001/x')).toBe('http://localhost:3001/x');
    expect(safeHref('/request-log/?id=1')).toBe('/request-log/?id=1');
    expect(safeHref('  https://example.com  ')).toBe('https://example.com');
  });

  it('refuses script and data schemes and protocol-relative URLs', () => {
    expect(safeHref('javascript:alert(1)')).toBeNull();
    expect(safeHref('JavaScript:alert(1)')).toBeNull();
    expect(safeHref('data:text/html,<script>1</script>')).toBeNull();
    expect(safeHref('//evil.example/x')).toBeNull();
    expect(safeHref('vbscript:x')).toBeNull();
    expect(safeHref('otpauth://totp/x')).toBeNull();
    expect(safeHref('')).toBeNull();
    expect(safeHref(null)).toBeNull();
    expect(safeHref(undefined)).toBeNull();
  });
});

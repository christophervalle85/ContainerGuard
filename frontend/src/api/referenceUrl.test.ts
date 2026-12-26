import { expect, it } from 'vitest';
import { safeHttpsUrl } from './referenceUrl';

it.each([
  'https://avd.aquasec.com/nvd/cve-2023-42364',
  'https://example.com/a?b=c#d',
])('accepts %s', (value) => {
  expect(safeHttpsUrl(value)).toBe(value);
});
it.each([
  ['another protocol', 'http://example.com/a'],
  ['a script', 'javascript:alert(1)'],
  ['a script after a line break', 'https://example.com\njavascript:alert(1)'],
  ['a data address', 'data:text/html,hello'],
  ['a relative address', '/scans'],
  ['an address without protocol', '//example.com'],
  ['a user name', 'https://avd.aquasec.com@example.com/'],
  ['a space', 'https://example.com/a b'],
  ['a leading space', ' https://example.com/'],
  ['a look-alike letter', 'https://exаmple.com/'],
  ['no host', 'https://'],
  ['too many characters', `https://example.com/${'a'.repeat(2048)}`],
  ['nothing', null],
  ['a number', 7],
  ['an object', { href: 'https://example.com' }],
])('rejects %s', (_, value) => {
  expect(safeHttpsUrl(value)).toBeNull();
});

import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  formatDate,
  formatDuration,
  formatSize,
  joinWords,
  systemName,
} from './format';

afterEach(() => vi.restoreAllMocks());

describe('formatting', () => {
  it.each([
    ['en-GB', '9 Oct 2026'],
    ['en-US', 'Oct 9, 2026'],
    ['de-DE', '09.10.2026'],
  ])('writes dates the way %s readers expect', (language, expected) => {
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue([language]);
    expect(formatDate('2026-10-09T12:00:00Z', 'date')).toBe(expected);
  });
  it('shows seconds only where they are asked for', () => {
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['en-GB']);
    const value = new Date(2026, 9, 9, 13, 49, 3);
    expect(formatDate(value, 'minute')).toBe('9 Oct 2026, 13:49');
    expect(formatDate(value, 'second')).toBe('9 Oct 2026, 13:49:03');
    expect(formatDate(value, 'time')).toBe('13:49');
  });
  it.each([
    [-5_000, '0 seconds'],
    [1_000, '1 second'],
    [59_999, '59 seconds'],
    [60_000, '1 minute'],
    [45 * 60_000, '45 minutes'],
    [2 * 3_600_000, '2 hours'],
    [72 * 3_600_000, '3 days'],
  ])('describes %d ms as %s', (milliseconds, expected) => {
    expect(formatDuration(milliseconds)).toBe(expected);
  });
  it.each([
    [512, '512 bytes'],
    [193_345, '193 KB'],
    [2_340_000, '2.3 MB'],
  ])('describes %d bytes as %s', (bytes, expected) => {
    expect(formatSize(bytes)).toBe(expected);
  });
  it.each([
    [['a'], 'a'],
    [['a', 'b'], 'a and b'],
    [['a', 'b', 'c'], 'a, b and c'],
  ])('joins %j', (words, expected) => {
    expect(joinWords(words)).toBe(expected);
  });
  it.each([
    ['debian', '9.8', 'Debian 9.8'],
    ['redhat', '9.4', 'Red Hat Enterprise Linux 9.4'],
    ['wolfi', null, 'Wolfi'],
    ['none', null, null],
    [null, null, null],
  ])('names the operating system %s %s', (family, version, expected) => {
    expect(systemName({ family, version, support_ended: false })).toBe(
      expected,
    );
  });
});

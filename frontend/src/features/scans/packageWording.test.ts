import { describe, expect, it } from 'vitest';
import { samplePackage } from '../../../tests/fixtures';
import { describeFix, describeList, packageNotes } from './packageWording';

const one = { fixed_version: '2.0', fix_versions: ['2.0'] };
const several = { fixed_version: null, fix_versions: ['2.0', '3.0', '4.0'] };
const severity = 'CRITICAL' as const;
const twoPlaces = { locations: ['usr/a', 'opt/b'] };

describe('fix wording', () => {
  it.each([
    [
      'one fixable vulnerability',
      { ...one, total: 1, with_fix: 1 },
      'Fixes it',
    ],
    ['all of them', { ...one, total: 5, with_fix: 5 }, 'Fixes all 5'],
    ['some of them', { ...one, total: 11, with_fix: 10 }, 'Fixes 10 of 11'],
    [
      'copies in two places',
      { ...one, ...twoPlaces, total: 2, with_fix: 2 },
      'In 2 places, update each',
    ],
    [
      'copies in two places, partly fixable',
      { ...one, ...twoPlaces, total: 3, with_fix: 2 },
      'Fixes 2 of 3',
    ],
    [
      'several versions, all fixable',
      { ...several, total: 16, with_fix: 16 },
      'All 16 have a fix',
    ],
    [
      'several versions, partly fixable',
      { ...several, total: 73, with_fix: 70 },
      '70 of 73 have a fix',
    ],
  ])('describes %s', (_, values, note) => {
    expect(describeFix({ ...samplePackage, ...values }, false)?.note).toBe(
      note,
    );
  });
  it.each([
    [{ ...one, total: 1, with_fix: 1 }, 'Fixes the 1 shown'],
    [{ ...one, total: 10, with_fix: 10 }, 'Fixes all 10 shown'],
    [{ ...one, total: 5, with_fix: 3 }, 'Fixes 3 of 5 shown'],
    [{ ...several, total: 7, with_fix: 7 }, 'All 7 shown have a fix'],
    [{ ...several, total: 7, with_fix: 4 }, '4 of 7 shown have a fix'],
  ])('limits the claim to what a filter shows: %j', (values, note) => {
    expect(describeFix({ ...samplePackage, ...values }, true)?.note).toBe(note);
  });
  it('names one version, or counts several', () => {
    expect(describeFix({ ...samplePackage, ...one }, false)?.version).toBe(
      '2.0',
    );
    expect(describeFix({ ...samplePackage, ...several }, false)?.version).toBe(
      '3 different versions',
    );
  });
  it('claims no fix when there is none', () => {
    expect(
      describeFix(
        {
          ...samplePackage,
          with_fix: 0,
          fix_versions: [],
          fixed_version: null,
        },
        false,
      ),
    ).toBeNull();
  });
  it('explains copies and several versions, only when there are any', () => {
    expect(packageNotes({ ...samplePackage, ...one })).toEqual([]);
    expect(
      packageNotes({ ...samplePackage, ...several, ...twoPlaces }),
    ).toEqual([
      expect.stringContaining('installed in 2 places'),
      expect.stringContaining('one update may not cover everything'),
    ]);
  });
  it.each([
    [57, {}, '57 packages have vulnerabilities, most severe first'],
    [1, {}, '1 package has vulnerabilities'],
    [
      1200,
      { hasFix: true },
      '1,200 packages have a fix available, most severe first.',
    ],
    [1, { hasFix: true }, '1 package has a fix available.'],
    [12, { severity }, '12 packages match, most severe first.'],
    [1, { severity }, '1 package matches.'],
    [12, { severity, hasFix: true }, '12 packages match, most severe first.'],
    [1, { severity, hasFix: true }, '1 package matches.'],
    [0, { hasFix: true }, 'No packages match.'],
    [0, { severity, hasFix: true }, 'No packages match.'],
  ])(
    'describes a list of %d with the filters %j',
    (total, filters, expected) => {
      expect(describeList(total, filters)).toBe(expected);
    },
  );
});

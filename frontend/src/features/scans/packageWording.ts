import type { FindingFilters } from '../../api/scans';
import type { PackageRecord } from '../../api/types';
import { formatNumber } from './format';

/** What updating a package fixes. Null when none of it can be fixed. */
export function describeFix(
  item: PackageRecord,
  filtered: boolean,
): { version: string; note: string } | null {
  if (item.with_fix === 0) return null;
  const total = formatNumber(item.total);
  const fixable = formatNumber(item.with_fix);
  const all = item.with_fix === item.total;
  // Under a filter the package may have more vulnerabilities than the ones shown.
  const shown = filtered ? ' shown' : '';
  if (item.fixed_version === null)
    return {
      version: `${formatNumber(item.fix_versions.length)} different versions`,
      note: all
        ? `All ${total}${shown} have a fix`
        : `${fixable} of ${total}${shown} have a fix`,
    };
  let note = `Fixes ${fixable} of ${total}${shown}`;
  if (all && item.locations.length > 1)
    note = `In ${formatNumber(item.locations.length)} places, update each`;
  else if (all && item.total === 1)
    note = filtered ? 'Fixes the 1 shown' : 'Fixes it';
  else if (all) note = `Fixes all ${total}${shown}`;
  return { version: item.fixed_version, note };
}

/** What to know before updating an open package. */
export function packageNotes(item: PackageRecord) {
  const notes: string[] = [];
  if (item.locations.length > 1)
    notes.push(
      `This package is installed in ${formatNumber(item.locations.length)} places. Each copy needs its own update. A copy inside another package’s folder changes when you update that package.`,
    );
  if (item.fix_versions.length > 1)
    notes.push(
      'The fixes are in different versions, so one update may not cover everything. Check the version on each row.',
    );
  return notes;
}

export function describeList(
  total: number,
  { severity, hasFix }: FindingFilters = {},
) {
  if (total === 0) return 'No packages match.';
  const one = total === 1;
  const packages = `${formatNumber(total)} package${one ? '' : 's'}`;
  const order = one ? '' : ', most severe first';
  if (severity) return `${packages} match${one ? 'es' : ''}${order}.`;
  const have = `${packages} ${one ? 'has' : 'have'}`;
  return hasFix
    ? `${have} a fix available${order}.`
    : `${have} vulnerabilities${order}`;
}

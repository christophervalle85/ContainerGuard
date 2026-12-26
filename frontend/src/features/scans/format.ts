import type { ScanDetails, Severity } from '../../api/types';

type Precision = 'date' | 'minute' | 'second' | 'time';
const styles: Record<Precision, Intl.DateTimeFormatOptions> = {
  date: { dateStyle: 'medium' },
  minute: { dateStyle: 'medium', timeStyle: 'short' },
  second: { dateStyle: 'medium', timeStyle: 'medium' },
  time: { timeStyle: 'short' },
};
/** Dates follow the browser's language settings and time zone. */
export function formatDate(value: string | Date, precision: Precision) {
  return new Intl.DateTimeFormat(
    [...navigator.languages],
    styles[precision],
  ).format(new Date(value));
}
export function formatNumber(value: number) {
  return value.toLocaleString('en-US');
}
function plural(count: number, word: string) {
  return `${formatNumber(count)} ${word}${count === 1 ? '' : 's'}`;
}
export function formatSize(bytes: number) {
  if (bytes < 1000) return plural(bytes, 'byte');
  if (bytes < 999_500) return `${Math.round(bytes / 1000)} KB`;
  return `${(bytes / 1_000_000).toFixed(1)} MB`;
}
/** Seconds for the first minute, then the largest whole unit. */
export function formatDuration(milliseconds: number) {
  const seconds = Math.max(0, Math.floor(milliseconds / 1000));
  if (seconds < 60) return plural(seconds, 'second');
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return plural(minutes, 'minute');
  const hours = Math.floor(minutes / 60);
  return hours < 48
    ? plural(hours, 'hour')
    : plural(Math.floor(hours / 24), 'day');
}
/** "critical, high and medium" */
export function joinWords(words: string[]) {
  return words.length < 2
    ? words.join('')
    : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

export const severities: { value: Severity; label: string }[] = [
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
  { value: 'UNKNOWN', label: 'Unknown' },
];

// The scanner's own identifiers, for the names that need more than a capital.
const systemNames: Record<string, string> = {
  alma: 'AlmaLinux',
  amazon: 'Amazon Linux',
  azurelinux: 'Azure Linux',
  'cbl-mariner': 'CBL-Mariner',
  centos: 'CentOS',
  opensuse: 'openSUSE',
  'opensuse.leap': 'openSUSE Leap',
  'opensuse.tumbleweed': 'openSUSE Tumbleweed',
  oracle: 'Oracle Linux',
  photon: 'Photon OS',
  redhat: 'Red Hat Enterprise Linux',
  rocky: 'Rocky Linux',
  sles: 'SUSE Linux Enterprise Server',
};
/** "Debian 9.8", or null when the scan names no operating system. */
export function systemName(system: ScanDetails['operating_system']) {
  if (!system?.family || system.family === 'none') return null;
  const name =
    systemNames[system.family] ??
    system.family.charAt(0).toUpperCase() + system.family.slice(1);
  return system.version ? `${name} ${system.version}` : name;
}

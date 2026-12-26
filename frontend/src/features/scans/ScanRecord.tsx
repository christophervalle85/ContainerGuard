import { useState } from 'react';
import type { ReactNode } from 'react';
import type { SbomMetadata, ScanDetails } from '../../api/types';
import { systemName } from './format';
import { Timestamp } from './Timestamp';

function CopyValue({ label, value }: { label: string; value: string }) {
  const [result, setResult] = useState<'Copied' | 'Copy failed' | null>(null);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setResult('Copied');
    } catch {
      setResult('Copy failed');
    }
  }
  return (
    <span className="copy-value">
      <code>{value}</code>
      <button
        type="button"
        className="button-secondary button-compact"
        onClick={() => void copy()}
      >
        {result ?? 'Copy'} <span className="sr-only">{label}</span>
      </button>
      <span className="sr-only" role="status">
        {result}
      </span>
    </span>
  );
}

/** When the scanner's vulnerability data was last updated, if that was saved. */
function databaseDate(scan: ScanDetails) {
  const value = scan.scanner_database_metadata?.UpdatedAt;
  if (typeof value !== 'string') return null;
  // The scanner writes nanoseconds, which not every browser can read.
  const date = value.replace(/(\.\d{3})\d+/, '$1');
  return Number.isNaN(Date.parse(date)) ? null : date;
}
function scannerName({ scanner_name, scanner_version }: ScanDetails) {
  if (!scanner_name) return null;
  const name = scanner_name.charAt(0).toUpperCase() + scanner_name.slice(1);
  return scanner_version ? `${name} ${scanner_version}` : name;
}

export function ScanRecord({
  scan,
  sbom,
}: {
  scan: ScanDetails;
  sbom?: SbomMetadata;
}) {
  const updated = databaseDate(scan);
  const facts: [string, ReactNode][] = [
    [
      'Operating system',
      scan.operating_system &&
        (systemName(scan.operating_system) ?? 'None found'),
    ],
    ['Platform', scan.platform],
    [
      'Vulnerability data from',
      updated && <Timestamp value={updated} precision="date" />,
    ],
    ['Scanner', scannerName(scan)],
    ['Submitted', <Timestamp value={scan.created_at} precision="second" />],
    [
      'Started',
      scan.started_at && (
        <Timestamp value={scan.started_at} precision="second" />
      ),
    ],
    [
      'Finished',
      scan.completed_at && (
        <Timestamp value={scan.completed_at} precision="second" />
      ),
    ],
    ['Scan ID', <CopyValue label="scan ID" value={scan.scan_id} />],
    [
      'Image digest',
      scan.digest && <CopyValue label="image digest" value={scan.digest} />,
    ],
  ];
  if (sbom?.sha256)
    facts.push([
      'Software list checksum',
      <CopyValue label="software list checksum" value={sbom.sha256} />,
    ]);
  return (
    <dl className="facts">
      {facts
        // A scan without a result never had the rest.
        .filter(([, value]) => value || scan.status === 'completed')
        .map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value || 'Not recorded for this scan'}</dd>
          </div>
        ))}
    </dl>
  );
}

import { useEffect, useRef, useState } from 'react';
import { downloadSbom } from '../../api/sboms';
import type { SbomMetadata, ScanDetails } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Trouble } from '../../components/Trouble';
import { formatNumber, formatSize } from './format';

function describeProblem(code: string | null) {
  switch (code) {
    case 'sbom_timeout':
      return 'it took too long';
    case 'sbom_unavailable':
      return 'the scanner didn’t start';
    case 'sbom_execution_failed':
      return 'the scanner had a problem';
    case 'sbom_output_limit':
      return 'the list was too big';
    case 'sbom_invalid_report':
      return 'the list couldn’t be read';
    default:
      return null;
  }
}

function Download({ scan, sbom }: { scan: ScanDetails; sbom: SbomMetadata }) {
  const [state, setState] = useState<'idle' | 'pending' | 'failed' | 'done'>(
    'idle',
  );
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  async function save() {
    if (state === 'pending') return;
    const controller = new AbortController();
    request.current = controller;
    setState('pending');
    try {
      const blob = await downloadSbom(scan.scan_id, controller.signal);
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      try {
        link.href = url;
        link.download = `${scan.scan_id}.cdx.json`;
        document.body.append(link);
        link.click();
      } finally {
        link.remove();
        URL.revokeObjectURL(url);
      }
      setState('done');
    } catch {
      if (!controller.signal.aborted) setState('failed');
    }
  }
  const format = [sbom.format, sbom.format_version].filter(Boolean).join(' ');
  const facts = [
    format,
    'JSON',
    sbom.size_bytes !== null && formatSize(sbom.size_bytes),
  ].filter(Boolean);
  return (
    <>
      <p>
        Every package the scanner recognised in this image
        {scan.package_count !== null &&
          `: ${formatNumber(scan.package_count)} in total`}
        .
      </p>
      <div className="download-row">
        <button
          type="button"
          className="button-secondary"
          aria-disabled={state === 'pending'}
          onClick={() => void save()}
        >
          {state === 'pending' ? 'Downloading…' : 'Download software list'}
        </button>
        {state !== 'failed' && <span>{facts.join(', ')}</span>}
      </div>
      <p className="sr-only" role="status">
        {state === 'done' && 'Download started'}
      </p>
      {state === 'failed' && (
        <p className="field-error" role="alert">
          <Icon name="cross" className="icon-small" />
          The download didn’t start. Try again.
        </p>
      )}
    </>
  );
}

export function SoftwareList({
  scan,
  sbom,
  notLoaded,
  onRetry,
}: {
  scan: ScanDetails;
  sbom: SbomMetadata | undefined;
  notLoaded: boolean;
  onRetry: () => void;
}) {
  const problem = describeProblem(sbom?.error_code ?? null);
  return (
    <section className="panel">
      <h2>Software list (SBOM)</h2>
      {notLoaded ? (
        <Trouble
          title="Couldn’t load the software list"
          detail="The result above is still correct."
          onRetry={onRetry}
        />
      ) : !sbom ? (
        <p>Loading the software list</p>
      ) : sbom.status === 'available' ? (
        <Download scan={scan} sbom={sbom} />
      ) : sbom.status === 'failed' ? (
        <p>
          It couldn’t be made for this scan{problem && `: ${problem}`}. The
          vulnerabilities aren’t affected. Scan again to try once more.
        </p>
      ) : (
        <p>No software list was saved for this scan. Scan again to make one.</p>
      )}
    </section>
  );
}

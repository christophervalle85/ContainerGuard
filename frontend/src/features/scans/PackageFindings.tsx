import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { listPackageFindings } from '../../api/scans';
import type { FindingFilters } from '../../api/scans';
import type { Finding, PackageRecord } from '../../api/types';
import { Trouble } from '../../components/Trouble';
import { useLoaded } from '../../hooks/useLoaded';
import { formatNumber, severities } from './format';

const PAGE_SIZE = 20;

/** Let a long path wrap after its slashes. */
function Path({ value }: { value: string }) {
  return value.split('/').map((part, index) => (
    <Fragment key={index}>
      {index > 0 && (
        <>
          /<wbr />
        </>
      )}
      {part}
    </Fragment>
  ));
}

function FindingRow({
  finding,
  showPath,
}: {
  finding: Finding;
  showPath: boolean;
}) {
  const severity = severities.find(({ value }) => value === finding.severity);
  return (
    <tr>
      <td>
        <span
          className={`severity-label severity-${finding.severity.toLowerCase()}`}
        >
          {severity?.label}
        </span>
      </td>
      <td>
        {finding.reference_url ? (
          <a
            className="finding-id"
            href={finding.reference_url}
            target="_blank"
            rel="noreferrer noopener"
          >
            {finding.vulnerability_id}
            <span className="sr-only"> (opens in a new tab)</span>
          </a>
        ) : (
          <span className="finding-id">{finding.vulnerability_id}</span>
        )}
        {finding.title && <p className="finding-title">{finding.title}</p>}
        {showPath && finding.package_path && (
          <span className="found-in">
            Found in <Path value={finding.package_path} />
          </span>
        )}
      </td>
      <td>
        {finding.fixed_version ? (
          <>
            <span className="phone-label">Fixed in </span>
            {finding.fixed_version}
          </>
        ) : (
          <span className="muted">No fix available</span>
        )}
      </td>
    </tr>
  );
}

function LoadingTrouble({ onRetry }: { onRetry: () => void }) {
  return (
    <Trouble
      title="Couldn’t load the vulnerabilities in this package"
      detail="The rest of the list still works."
      onRetry={onRetry}
    />
  );
}

/** The vulnerabilities in one open package, most severe first. */
export function PackageFindings({
  scanId,
  item,
  filters,
}: {
  scanId: string;
  item: PackageRecord;
  filters: FindingFilters;
}) {
  // The row passes a new object on every reload, so depend on the values.
  const { package_type, package_name, installed_version } = item;
  const { severity, hasFix } = filters;
  const load = useCallback(
    (offset: number, signal: AbortSignal) =>
      listPackageFindings(
        scanId,
        { package_type, package_name, installed_version },
        { limit: PAGE_SIZE, offset },
        { severity, hasFix },
        signal,
      ),
    [scanId, package_type, package_name, installed_version, severity, hasFix],
  );
  const loadFirst = useCallback(
    (signal: AbortSignal) => load(0, signal),
    [load],
  );
  const first = useLoaded(loadFirst);
  const [more, setMore] = useState<Finding[]>([]);
  const [moreState, setMoreState] = useState<'idle' | 'loading' | 'failed'>(
    'idle',
  );
  const request = useRef<AbortController | null>(null);
  const progress = useRef<HTMLSpanElement>(null);
  const moveFocus = useRef(false);
  useEffect(() => () => request.current?.abort(), []);

  const findings = [...(first.data?.items ?? []), ...more];
  const total = first.data?.total ?? 0;
  const finished = findings.length >= total;
  useEffect(() => {
    // The button is gone once everything is listed.
    if (finished && moveFocus.current) progress.current?.focus();
    moveFocus.current = false;
  }, [finished, more]);

  async function showMore() {
    if (moreState === 'loading') return;
    const controller = new AbortController();
    request.current = controller;
    setMoreState('loading');
    try {
      const page = await load(findings.length, controller.signal);
      if (controller.signal.aborted) return;
      moveFocus.current = true;
      setMore((previous) => [...previous, ...page.items]);
      setMoreState('idle');
    } catch {
      if (!controller.signal.aborted) setMoreState('failed');
    }
  }

  if (first.failed) return <LoadingTrouble onRetry={first.retry} />;
  if (!first.data)
    return (
      <p className="busy" role="status">
        <span className="pulse" aria-hidden="true" />
        Loading vulnerabilities
      </p>
    );
  const next = Math.min(PAGE_SIZE, total - findings.length);
  return (
    <>
      <table className="findings">
        <caption className="sr-only">Vulnerabilities in this package</caption>
        <colgroup>
          <col className="severity-column" />
          <col />
          <col className="fix-column" />
        </colgroup>
        <thead>
          <tr>
            <th scope="col">Severity</th>
            <th scope="col">Vulnerability</th>
            <th scope="col">Fixed in</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((finding, index) => (
            <FindingRow
              // One vulnerability can be listed for several places.
              key={index}
              finding={finding}
              showPath={item.locations.length > 1}
            />
          ))}
        </tbody>
      </table>
      {moreState === 'failed' ? (
        <LoadingTrouble onRetry={() => void showMore()} />
      ) : (
        total > PAGE_SIZE && (
          <div className="show-more">
            {!finished && (
              <button
                type="button"
                className="button-secondary"
                aria-disabled={moreState === 'loading'}
                onClick={() => void showMore()}
              >
                {moreState === 'loading' ? 'Loading…' : `Show ${next} more`}
              </button>
            )}
            <span
              ref={progress}
              tabIndex={-1}
              // At the end it takes focus, which already reads it out.
              role={finished ? undefined : 'status'}
            >
              Showing {formatNumber(findings.length)} of {formatNumber(total)}{' '}
              in this package
            </span>
          </div>
        )
      )}
    </>
  );
}

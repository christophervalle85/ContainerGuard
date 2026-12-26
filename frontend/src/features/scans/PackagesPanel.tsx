import { useCallback, useEffect, useRef } from 'react';
import { Link, useSearchParams } from 'react-router';
import { listPackages } from '../../api/scans';
import type { FindingFilters } from '../../api/scans';
import { severitySchema } from '../../api/types';
import type { ScanDetails, Severity } from '../../api/types';
import { Icon } from '../../components/Icon';
import { Trouble } from '../../components/Trouble';
import { useLoaded } from '../../hooks/useLoaded';
import { formatNumber, severities } from './format';
import { PackageRow } from './PackageRow';
import { describeList } from './packageWording';

const PAGE_SIZE = 20;

/** The start of the page that `value` falls on. */
function pageStart(value: string | null) {
  const offset = value !== null && /^\d{1,9}$/.test(value) ? Number(value) : 0;
  return offset - (offset % PAGE_SIZE);
}

/**
 * A filter's count, blank while it is unknown. It always has room for the count
 * without filters, so that the buttons stay where they are.
 */
function Count({ known, widest }: { known?: string; widest?: string }) {
  return (
    <b className="count">
      {known !== undefined && <span>{known}</span>}
      <span className="count-room" aria-hidden="true">
        {widest}
      </span>
    </b>
  );
}
const show = (count?: number) =>
  count === undefined ? undefined : formatNumber(count);
const showPart = (part?: number, whole?: number) =>
  part === undefined || whole === undefined
    ? undefined
    : `${formatNumber(part)} of ${formatNumber(whole)}`;

/** Move to the start of a list, scrolling only if it is out of view. */
function goToStart(list: HTMLElement) {
  list.focus({ preventScroll: true });
  const { top } = list.getBoundingClientRect();
  if (top >= 0 && top < window.innerHeight) return;
  const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  list.scrollIntoView({
    block: 'start',
    behavior: still ? 'instant' : 'smooth',
  });
}

function Packages({ scan }: { scan: ScanDetails }) {
  const [params, setParams] = useSearchParams();
  const allButton = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const turnedPage = useRef(false);
  const offset = pageStart(params.get('offset'));
  const severity = severitySchema.safeParse(params.get('severity')).data;
  const hasFix = params.get('has_fix') === 'true';
  const load = useCallback(
    async (signal: AbortSignal) => {
      const filters: FindingFilters = { severity, hasFix };
      return {
        filters,
        page: await listPackages(
          scan.scan_id,
          { limit: PAGE_SIZE, offset },
          filters,
          signal,
        ),
      };
    },
    [scan.scan_id, severity, hasFix, offset],
  );
  const { data, loading, failed, retry } = useLoaded(load);
  const page = data?.page;
  const total = page?.total ?? 0;

  // A shared link may point past the last page.
  const lastPage = Math.max(0, pageStart(String(total - 1)));
  const pastTheEnd = !loading && !failed && total > 0 && offset > lastPage;
  useEffect(() => {
    if (!pastTheEnd) return;
    setParams(
      (previous) => {
        previous.set('offset', String(lastPage));
        return previous;
      },
      { replace: true },
    );
  }, [pastTheEnd, lastPage, setParams]);

  function update(change: Record<string, string | null>) {
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(change))
        if (value === null) next.delete(key);
        else next.set(key, value);
      return next;
    });
  }
  const filterBy = (value: Severity | null) =>
    update({ severity: value, offset: null });
  function goTo(value: number) {
    turnedPage.current = true;
    update({ offset: value === 0 ? null : String(value) });
  }
  // The buttons are below the list, so a new page would be read from its end.
  useEffect(() => {
    if (loading || !list.current) return;
    if (turnedPage.current || list.current.getBoundingClientRect().bottom < 0)
      goToStart(list.current);
    turnedPage.current = false;
  }, [loading, page]);

  const shown = data?.filters;
  // Each filter's counts take the other filter into account. Without the other
  // filter they are the scan's own totals; with it, only an answer to that same
  // filter has them.
  const saved = scan.vulnerabilities;
  const bySeverity = hasFix ? shown?.hasFix && page?.facets : saved;
  const byFix = severity ? shown?.severity === severity && page?.facets : saved;
  const known = bySeverity || undefined;
  const withFix = (byFix || undefined)?.with_fix;
  const noFix = withFix === 0 && !hasFix;

  const filtered = !!(shown?.severity || shown?.hasFix);
  const start = page?.offset ?? 0;
  const end = start + (page?.items.length ?? 0);
  const range = `${formatNumber(start + 1)} to ${formatNumber(end)} of ${formatNumber(total)}`;
  const canGoBack = !loading && offset > 0;
  const canGoOn = !loading && offset + PAGE_SIZE < total;
  const everything = new URLSearchParams(params);
  for (const key of ['severity', 'has_fix', 'offset']) everything.delete(key);

  return (
    <>
      <div className="filters">
        <div
          className="filter-buttons severity-filter"
          role="group"
          aria-label="Filter by severity"
        >
          <button
            ref={allButton}
            type="button"
            aria-pressed={!severity}
            onClick={() => filterBy(null)}
          >
            All <Count known={show(known?.total)} widest={show(saved?.total)} />
          </button>
          {severities.map(({ value, label }) => (
            <button
              key={value}
              type="button"
              aria-pressed={severity === value}
              disabled={known?.counts[value] === 0 && severity !== value}
              onClick={() => filterBy(value)}
            >
              {label}{' '}
              <Count
                known={show(known?.counts[value])}
                widest={show(saved?.counts[value])}
              />
            </button>
          ))}
        </div>
        <div className="filter-buttons">
          <button
            type="button"
            aria-pressed={hasFix}
            // Not disabled: that would drop keyboard focus when it is turned off.
            aria-disabled={noFix}
            onClick={() =>
              !noFix &&
              update({ has_fix: hasFix ? null : 'true', offset: null })
            }
          >
            <Icon name={hasFix ? 'tick' : 'tool'} className="icon-small" />
            Fix available{' '}
            <Count
              known={showPart(
                withFix,
                severity ? saved?.counts[severity] : saved?.total,
              )}
              widest={showPart(saved?.with_fix, saved?.total)}
            />
          </button>
        </div>
      </div>
      <div
        ref={list}
        className="package-list"
        role="group"
        aria-label={
          page && page.items.length > 0 && !failed
            ? `Packages ${range}`
            : 'Packages'
        }
        tabIndex={-1}
      >
        {failed ? (
          <Trouble
            title="Couldn’t load the packages"
            detail="The result above is still correct."
            onRetry={retry}
          />
        ) : (
          !page && (
            <p className="busy">
              <span className="pulse" aria-hidden="true" />
              Loading packages
            </p>
          )
        )}
        <p className="list-note" hidden={failed || !page}>
          <span role="status">
            {page && !failed && describeList(total, shown)}
          </span>
          {filtered && (
            <>
              {' '}
              <Link
                to={{ search: everything.toString() }}
                onClick={() => allButton.current?.focus()}
              >
                Show all
              </Link>
            </>
          )}
        </p>
        {page && !failed && page.items.length > 0 && (
          <div
            className={loading ? 'table-scroll is-loading' : 'table-scroll'}
            aria-busy={loading}
          >
            <table className="packages">
              <caption className="sr-only">
                Packages with vulnerabilities
              </caption>
              <colgroup>
                <col className="package-column" />
                <col className="severity-column" />
                <col />
              </colgroup>
              <thead>
                <tr>
                  <th scope="col">Package</th>
                  <th scope="col">Vulnerabilities</th>
                  <th scope="col">Fixed in</th>
                </tr>
              </thead>
              <tbody>
                {page.items.map((item) => (
                  <PackageRow
                    key={JSON.stringify([
                      item.package_type,
                      item.package_name,
                      item.installed_version,
                    ])}
                    scanId={scan.scan_id}
                    item={item}
                    filters={data.filters}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {page && !failed && total > PAGE_SIZE && (
        <nav className="pagination" aria-label="Package pages">
          <span className="pagination-summary">Packages {range}</span>
          <div className="pagination-actions">
            {/* Not disabled: that would drop keyboard focus while a page loads. */}
            <button
              type="button"
              className="button-secondary"
              aria-disabled={!canGoBack}
              onClick={() => canGoBack && goTo(offset - PAGE_SIZE)}
            >
              Previous page
            </button>
            <button
              type="button"
              className="button-secondary"
              aria-disabled={!canGoOn}
              onClick={() => canGoOn && goTo(offset + PAGE_SIZE)}
            >
              Next page
            </button>
          </div>
        </nav>
      )}
    </>
  );
}

export function PackagesPanel({ scan }: { scan: ScanDetails }) {
  if (scan.vulnerabilities?.total === 0 && scan.package_count)
    return (
      <p className="quiet">
        <strong>No known vulnerabilities found</strong>
        <span>
          The scanner looked up{' '}
          {scan.package_count === 1
            ? 'the only package'
            : scan.package_count === 2
              ? 'both packages'
              : `all ${formatNumber(scan.package_count)} packages`}{' '}
          it recognised.
        </span>
      </p>
    );
  return <Packages scan={scan} />;
}

import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation, useNavigate } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../../app/App';
import {
  availableSbom,
  completedScan,
  counts,
  evaluation,
  failedSbom,
  failedScan,
  packagePage,
  sampleFinding,
  samplePackage,
  sampleScan,
  scanId,
  unfinishedScan,
} from '../../../tests/fixtures';
import {
  deferred,
  json,
  otherPolicy,
  otherPolicyId,
  page,
  policy,
  secondVersion,
  version,
} from '../../../tests/policyFixtures';
import { savedCheck } from '../../../tests/resultCases';
import { scanServer } from '../../../tests/scanServer';

const NOW = '2026-10-10T20:00:00Z';
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.parse(NOW) });
  vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['en-GB']);
});
function Observe() {
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  return (
    <>
      <span data-testid="location">{pathname + search}</span>
      <button onClick={() => navigate(-1)}>Browser back</button>
    </>
  );
}
function open(query = '') {
  render(
    <MemoryRouter initialEntries={[`/scans/${scanId}${query}`]}>
      <App />
      <Observe />
    </MemoryRouter>,
  );
  return userEvent.setup();
}
const location = () => screen.getByTestId('location').textContent;
const button = (name: string | RegExp) => screen.getByRole('button', { name });
const tab = (name: string) => screen.getByRole('tab', { name });
const answer = (name: string) => screen.findByRole('region', { name });
/** What a screen reader is told without moving focus. */
const announced = () =>
  screen
    .getAllByRole('status')
    .map((element) => element.textContent)
    .join(' | ');
const failing = () => json({}, 503);
const clean = {
  ...completedScan,
  vulnerabilities: { total: 0, with_fix: 0, counts: counts() },
};
const checked = (...records: ReturnType<typeof evaluation>[]) => ({
  evaluations: () =>
    page(records.length ? records : [evaluation({ counts: counts(1, 0, 2) })]),
});

describe('scan page', () => {
  it('names the image, its full reference and its date', async () => {
    scanServer(checked());
    open();
    expect(
      await screen.findByRole('heading', { level: 1, name: 'alpine:3.20.0' }),
    ).toBeInTheDocument();
    expect(
      screen.getByText('docker.io/library/alpine:3.20.0'),
    ).toBeInTheDocument();
    const [date] = document.querySelectorAll('time');
    expect(date).toHaveAttribute('datetime', completedScan.completed_at);
    expect(date).toHaveTextContent('9 Oct 2026');
    expect(date.parentElement).toHaveTextContent(/^Scanned/);
    await answer('Doesn’t meet “Release gate”');
    expect(screen.getByRole('link', { name: 'Scan again' })).toHaveAttribute(
      'href',
      '/scans?image=docker.io%2Flibrary%2Falpine%3A3.20.0',
    );
  });
  it('keeps the unsupported system warning in the box when the policy is met', async () => {
    scanServer({
      scan: () =>
        json({
          ...completedScan,
          operating_system: {
            family: 'debian',
            version: '9.8',
            support_ended: true,
          },
        }),
      ...checked(evaluation()),
    });
    open();
    const box = await answer('Meets “Release gate”');
    expect(box).toHaveTextContent(
      'Its operating system, Debian 9.8, no longer gets security updates, so there may be more than the scan found.',
    );
  });
  it('offers one "Scan again", not two', async () => {
    scanServer(checked(evaluation({ hasSbom: false })));
    open();
    await answer('Doesn’t meet “Release gate”');
    expect(screen.getAllByRole('link', { name: 'Scan again' })).toHaveLength(1);
  });
  it('shows a loading text, then reads the result out once', async () => {
    const scan = deferred();
    scanServer({ scan: () => scan.promise, ...checked() });
    open();
    expect(announced()).toBe('Loading this scan');
    await act(async () => scan.resolve(json(completedScan)));
    await answer('Doesn’t meet “Release gate”');
    expect(announced().match(/Doesn’t meet/g)).toHaveLength(1);
  });
  it('rejects a completed scan without its totals', async () => {
    scanServer({
      scan: () => json({ ...completedScan, vulnerabilities: null }),
    });
    open();
    await answer('Couldn’t load this scan');
  });
  it('claims nothing about policies it has not loaded', async () => {
    const { queries } = scanServer({
      scan: () => json({ ...completedScan, digest: null }),
    });
    open();
    const box = await answer('Not checked against a policy yet');
    expect(queries('/policies')).toEqual([]);
    expect(box).toHaveTextContent(
      'Whether these vulnerabilities are acceptable depends on your limits.',
    );
    expect(box).not.toHaveTextContent(/haven’t set any/);
  });
  it('explains a missing scan', async () => {
    scanServer({ scan: () => json({}, 404) });
    open();
    const box = await answer('Scan not found');
    expect(
      within(box).getByRole('link', { name: 'Back to scans' }),
    ).toHaveAttribute('href', '/scans');
    expect(screen.queryByRole('tablist')).not.toBeInTheDocument();
  });
  it('loads again after a failed first load, without losing focus', async () => {
    const { responses } = scanServer({ scan: failing });
    const user = open();
    await answer('Couldn’t load this scan');
    responses.scan = () => json(completedScan);
    await user.click(button('Try again'));
    expect(screen.getByRole('main')).toHaveFocus();
    await screen.findByRole('heading', { level: 1, name: 'alpine:3.20.0' });
  });
  it('shows a failed scan without tabs, and keeps its record', async () => {
    scanServer({ scan: () => json(failedScan) });
    const user = open();
    const box = await answer('Scan failed: image not found');
    expect(
      within(box).getByRole('link', { name: 'Correct the name' }),
    ).toHaveAttribute(
      'href',
      '/scans?image=docker.io%2Flibrary%2Falpine%3A3.20.0',
    );
    expect(document.querySelector('.scan-line')).toHaveTextContent(/Tried 9/);
    expect(screen.queryByRole('tablist')).not.toBeInTheDocument();
    await user.click(screen.getByText('Scan record'));
    expect(screen.getByText(scanId)).toBeVisible();
    expect(screen.queryByText('Image digest')).not.toBeInTheDocument();
  });

  it.each([
    ['still scanning', unfinishedScan, 'Scanning, 8 minutes so far'],
    ['finished', completedScan, 'Doesn’t meet “Release gate”'],
  ])(
    'reconnects by itself and shows the scan %s',
    async (_, current, heading) => {
      vi.useFakeTimers({
        now: Date.parse(unfinishedScan.started_at!) + 8 * 60_000,
      });
      const advance = (milliseconds: number) =>
        act(async () => {
          await vi.advanceTimersByTimeAsync(milliseconds);
        });
      const { responses, posts } = scanServer({
        scan: () => json(unfinishedScan),
        ...checked(),
      });
      render(
        <MemoryRouter initialEntries={[`/scans/${scanId}`]}>
          <App />
        </MemoryRouter>,
      );
      await advance(0);
      responses.scan = () => Promise.reject(new TypeError('connection lost'));
      await advance(12_000);
      const notice =
        /^Lost contact with ContainerGuard at \d\d:\d\d\. Trying again by itself\./;
      expect(
        screen.getByText(notice, { selector: '.lost-contact' }),
      ).toBeInTheDocument();
      expect(
        screen.getByRole('region', { name: 'Scanning' }),
      ).toHaveTextContent(
        'The scan may still be running. This page will update when it reconnects.',
      );
      responses.scan = () => json(current);
      await advance(3_000);
      await advance(0);
      expect(screen.queryByText(notice)).not.toBeInTheDocument();
      expect(screen.getByRole('region', { name: heading })).toBeInTheDocument();
      expect(posts()).toHaveLength(0);
    },
  );

  it('gives no pass, and no list, when no packages were recognised', async () => {
    scanServer({
      scan: () => json({ ...clean, package_count: 0 }),
      ...checked(evaluation({ evaluator_version: 1 })),
    });
    open();
    const box = await answer('Nothing to check');
    expect(box).not.toHaveClass('verdict-met');
    expect(screen.getAllByRole('tab').map((item) => item.textContent)).toEqual([
      'Policy checks',
      'Details',
    ]);
    const entry = await screen.findByRole('heading', {
      name: 'Met “Release gate” Made under older rules',
    });
    expect(entry.querySelector('.tone-met')).toBeNull();
    expect(screen.getByText(/Don’t rely on this result/)).toBeInTheDocument();
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });
  it('shows a nothing_to_check decision without pass wording or style', async () => {
    scanServer({
      scan: () => json({ ...clean, package_count: 0 }),
      ...checked(evaluation({ outcome: 'nothing_to_check' })),
    });
    open();
    await answer('Nothing to check');
    const entry = await screen.findByRole('heading', {
      name: 'Nothing to check for “Release gate”',
    });
    expect(entry.querySelector('.tone-plain')).not.toBeNull();
    expect(document.querySelector('.tone-met, .verdict-met')).toBeNull();
    expect(screen.getByRole('main')).not.toHaveTextContent(
      /\bmeets?\b|\bmet\b/i,
    );
  });
  it('gives no answer when nobody recorded whether packages were recognised', async () => {
    scanServer({
      scan: () => json({ ...clean, package_count: null }),
      ...checked(evaluation({ evaluator_version: 1 })),
    });
    open();
    await answer('Not enough saved to give an answer');
    await screen.findByText('Made under older rules');
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    expect(document.querySelector('.tone-met, .verdict-met')).toBeNull();
    expect(
      screen.queryByRole('tab', { name: 'Vulnerabilities' }),
    ).not.toBeInTheDocument();
  });
  it('marks a sample scan and offers no policy check', async () => {
    scanServer({ scan: () => json(sampleScan) });
    open();
    await answer('This is a sample, not a real scan');
    expect(screen.getAllByRole('tab').map((item) => item.textContent)).toEqual([
      'Vulnerabilities',
      'Details',
    ]);
    expect(
      screen.queryByRole('link', { name: 'Scan again' }),
    ).not.toBeInTheDocument();
  });
});

describe('when a scan finishes while the page is open', () => {
  async function finish(focus: () => HTMLElement | null) {
    vi.useFakeTimers({ now: Date.parse(unfinishedScan.started_at!) });
    const advance = (milliseconds: number) =>
      act(async () => {
        await vi.advanceTimersByTimeAsync(milliseconds);
      });
    const { responses } = scanServer({
      scan: () => json(unfinishedScan),
      ...checked(),
    });
    render(
      <MemoryRouter initialEntries={[`/scans/${scanId}`]}>
        <App />
      </MemoryRouter>,
    );
    await advance(0);
    act(() => focus()?.focus());
    responses.scan = () => json(completedScan);
    await advance(3_000);
    await advance(0);
    return screen.getByRole('region', { name: 'Doesn’t meet “Release gate”' });
  }
  it('moves focus to the answer if it was in the replaced part', async () => {
    const box = await finish(() =>
      screen.getByRole('button', { name: 'Copy scan ID', hidden: true }),
    );
    expect(box).toHaveFocus();
  });
  it('leaves focus alone elsewhere on the page', async () => {
    await finish(() => screen.getByRole('link', { name: 'Back to scans' }));
    expect(screen.getByRole('link', { name: 'Back to scans' })).toHaveFocus();
  });
  it('does not take focus if nothing had it', async () => {
    await finish(() => null);
    expect(document.body).toHaveFocus();
  });
});

describe('tabs', () => {
  it('follows the arrow, Home and End keys and keeps the choice in the URL', async () => {
    scanServer(checked());
    const user = open('?severity=HIGH');
    const first = await screen.findByRole('tab', { name: 'Vulnerabilities' });
    first.focus();
    await user.keyboard('{ArrowRight}');
    expect(tab('Policy checks')).toHaveFocus();
    expect(tab('Policy checks')).toHaveAttribute('aria-selected', 'true');
    expect(location()).toMatch(/severity=HIGH&tab=checks$/);
    await user.keyboard('{End}');
    expect(tab('Details')).toHaveFocus();
    await user.keyboard('{ArrowRight}');
    expect(first).toHaveFocus();
    expect(location()).not.toMatch(/tab=/);
    await user.keyboard('{ArrowLeft}{Home}');
    expect(first).toHaveFocus();
    expect(tab('Details')).toHaveAttribute('tabindex', '-1');
  });
  it('opens the tab named in the URL and names its panel', async () => {
    scanServer(checked());
    open('?tab=details');
    const panel = await screen.findByRole('tabpanel', { name: 'Details' });
    expect(panel).toBeVisible();
    expect(tab('Details')).toHaveAttribute('aria-controls', panel.id);
    expect(screen.getAllByRole('tabpanel')).toHaveLength(1);
  });
  it('ignores an unknown tab and returns to the previous one with Back', async () => {
    scanServer(checked());
    const user = open('?tab=other');
    expect(
      await screen.findByRole('tab', { name: 'Vulnerabilities' }),
    ).toHaveAttribute('aria-selected', 'true');
    await user.click(tab('Details'));
    await user.click(button('Browser back'));
    expect(tab('Vulnerabilities')).toHaveAttribute('aria-selected', 'true');
  });
});

describe('vulnerabilities', () => {
  it('lists packages with their severities and fix', async () => {
    const { queries } = scanServer(checked());
    open();
    const row = (
      await screen.findByRole('button', { name: /busybox/ })
    ).closest('tr');
    expect(row).toHaveTextContent('Installed: 1.36.1-r15');
    expect(row).toHaveTextContent('1 critical2 medium');
    expect(row).toHaveTextContent('1.36.1-r29 Fixes 1 of 3');
    expect(screen.getByText(/^1 package has vulnerabilities/)).toHaveAttribute(
      'role',
      'status',
    );
    expect(queries('/packages')).toEqual([{ limit: '20', offset: '0' }]);
    expect(
      screen.queryByRole('navigation', { name: 'Package pages' }),
    ).not.toBeInTheDocument();
  });
  it('filters through the URL and the API, and starts at the first page again', async () => {
    const { queries } = scanServer({
      packages: (url) =>
        json(
          packagePage([samplePackage], {
            total: 57,
            offset: Number(url.searchParams.get('offset')),
          }),
        ),
    });
    const user = open('?offset=40');
    await screen.findByRole('button', { name: /busybox/ });
    await user.click(button('Critical 1'));
    expect(location()).toMatch(/\?severity=CRITICAL$/);
    await user.click(
      await screen.findByRole('button', { name: 'Fix available 1 of 1' }),
    );
    expect(location()).toMatch(/\?severity=CRITICAL&has_fix=true$/);
    await waitFor(() =>
      expect(queries('/packages')).toEqual([
        { limit: '20', offset: '40' },
        { limit: '20', offset: '0', severity: 'CRITICAL' },
        { limit: '20', offset: '0', severity: 'CRITICAL', has_fix: 'true' },
      ]),
    );
    expect(
      await screen.findByRole('button', { name: 'Critical 1' }),
    ).toHaveAttribute('aria-pressed', 'true');
    await user.click(await screen.findByRole('link', { name: 'Show all' }));
    expect(location()).toBe(`/scans/${scanId}`);
    expect(button('All 3')).toHaveFocus();
  });
  it('shows counts that already include the other filter', async () => {
    scanServer();
    open('?has_fix=true');
    expect(await screen.findByRole('button', { name: 'All 1' })).toBeEnabled();
    expect(button('Critical 1')).toBeEnabled();
    expect(button('Medium 0')).toBeDisabled();
    expect(
      screen.getByRole('button', { name: 'Fix available 1 of 3' }),
    ).toHaveAttribute('aria-pressed', 'true');
  });
  it('counts the fixes out of the vulnerabilities of the chosen severity', async () => {
    scanServer();
    const user = open();
    const fix = await screen.findByRole('button', {
      name: 'Fix available 1 of 3',
    });
    expect(fix).toHaveAttribute('aria-pressed', 'false');
    await user.click(button('Critical 1'));
    await waitFor(() =>
      expect(fix).toHaveAccessibleName('Fix available 1 of 1'),
    );
    expect(await screen.findByText('1 package matches.')).toBeInTheDocument();
    await user.click(button(/^All/));
    await user.click(fix);
    expect(fix).toHaveAttribute('aria-pressed', 'true');
    expect(
      await screen.findByText('1 package has a fix available.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Show all' })).toBeInTheDocument();
  });
  it('offers no fix filter when nothing has a fix, but lets it be turned off', async () => {
    const none = { counts: counts(1, 0, 2), total: 3, with_fix: 0 };
    const { queries } = scanServer({
      scan: () => json({ ...completedScan, vulnerabilities: none }),
      packages: (url) =>
        json(
          url.searchParams.has('has_fix')
            ? packagePage([], {
                facets: { counts: counts(), total: 0, with_fix: 0 },
              })
            : packagePage([samplePackage], { facets: none }),
        ),
    });
    const user = open('?has_fix=true');
    const fix = await screen.findByRole('button', {
      name: 'Fix available 0 of 3',
    });
    expect(fix).toHaveAttribute('aria-disabled', 'false');
    await user.click(fix);
    expect(location()).toBe(`/scans/${scanId}`);
    expect(fix).toHaveAttribute('aria-disabled', 'true');
    expect(fix).toHaveFocus();
    await user.click(fix);
    expect(location()).toBe(`/scans/${scanId}`);
    await screen.findByRole('button', { name: /busybox/ });
    expect(queries('/packages')).toHaveLength(2);
  });
  it('shows no count it does not know yet', async () => {
    scanServer({ packages: () => deferred().promise });
    open('?has_fix=true');
    expect(
      await screen.findByRole('button', { name: 'Critical' }),
    ).toBeEnabled();
    expect(
      screen.getByRole('button', { name: 'Fix available 1 of 3' }),
    ).toBeInTheDocument();
    expect(screen.getByText('Loading packages')).toBeInTheDocument();
  });
  it.each([
    ['loads', () => deferred().promise],
    ['fails', failing],
  ])(
    'never shows counts of the previous filter while the next one %s',
    async (_, packages) => {
      const { responses } = scanServer();
      const user = open('?has_fix=true');
      expect(
        await screen.findByRole('button', { name: 'Medium 0' }),
      ).toBeDisabled();
      responses.packages = packages;
      const fix = screen.getByRole('button', { name: /^Fix available/ });
      await user.click(fix);
      // Without a filter, the scan's own totals are the right ones.
      expect(button('Medium 2')).toBeEnabled();
      expect(button('All 3')).toBeEnabled();
      await user.click(fix);
      // The last answer was for this filter, so it is still right.
      expect(button('Medium 0')).toBeDisabled();
      await user.click(button('Critical 1'));
      expect(fix).toHaveAccessibleName('Fix available');
      expect(button('Critical 1')).toBeEnabled();
    },
  );
  it.each([
    ['loads', () => deferred().promise],
    ['fails', failing],
  ])(
    'leaves every severity enabled while its count is unknown because the list %s',
    async (_, packages) => {
      const { responses } = scanServer();
      const user = open();
      expect(
        await screen.findByRole('button', { name: 'High 0' }),
      ).toBeDisabled();
      responses.packages = packages;
      await user.click(screen.getByRole('button', { name: /^Fix available/ }));
      for (const name of ['All', 'Critical', 'High', 'Medium'])
        expect(button(name)).toBeEnabled();
    },
  );
  it('keeps the old rows, dimmed, while a page loads, then moves to its start', async () => {
    const second = deferred();
    scanServer({
      packages: (url) =>
        url.searchParams.get('offset') === '20'
          ? second.promise
          : json(packagePage([samplePackage], { total: 21 })),
    });
    const user = open();
    await screen.findByText('Packages 1 to 1 of 21');
    const next = button('Next page');
    await user.click(next);
    expect(location()).toMatch(/\?offset=20$/);
    expect(button(/busybox/)).toBeInTheDocument();
    expect(button(/busybox/).closest('[aria-busy]')).toHaveAttribute(
      'aria-busy',
      'true',
    );
    expect(next).toHaveFocus();
    await act(async () =>
      second.resolve(
        json(
          packagePage([{ ...samplePackage, package_name: 'zlib' }], {
            total: 21,
            offset: 20,
          }),
        ),
      ),
    );
    expect(await screen.findByRole('button', { name: /zlib/ })).toBeVisible();
    expect(screen.getByText('Packages 21 to 21 of 21')).toBeInTheDocument();
    expect(
      screen.getByRole('group', { name: 'Packages 21 to 21 of 21' }),
    ).toHaveFocus();
    expect(next).toHaveAttribute('aria-disabled', 'true');
    await user.click(next);
    expect(location()).toMatch(/\?offset=20$/);
  });
  it.each([
    [false, 'smooth'],
    [true, 'instant'],
  ])(
    'scrolls to the start of a new page only if it is out of view (reduced motion: %s)',
    async (matches, behavior) => {
      vi.spyOn(window, 'matchMedia').mockReturnValue({
        matches,
      } as MediaQueryList);
      const scroll = vi.spyOn(Element.prototype, 'scrollIntoView');
      const place = vi.spyOn(Element.prototype, 'getBoundingClientRect');
      const at = (top: number) => ({ top, bottom: top + 900 }) as DOMRect;
      scanServer({
        packages: (url) =>
          json(
            packagePage([samplePackage], {
              total: 60,
              offset: Number(url.searchParams.get('offset')),
            }),
          ),
      });
      const user = open();
      await screen.findByText('Packages 1 to 1 of 60');
      expect(document.body).toHaveFocus();
      place.mockReturnValue(at(100));
      await user.click(button('Next page'));
      const list = await screen.findByRole('group', {
        name: 'Packages 21 to 21 of 60',
      });
      expect(list).toHaveFocus();
      expect(scroll).not.toHaveBeenCalled();
      place.mockReturnValue(at(-500));
      await user.click(button('Previous page'));
      await screen.findByText('Packages 1 to 1 of 60');
      expect(list).toHaveFocus();
      expect(scroll.mock.calls).toEqual([[{ block: 'start', behavior }]]);
      expect(scroll.mock.contexts).toEqual([list]);
    },
  );
  it('moves to the list after a filter only if the reader is below it', async () => {
    const place = vi.spyOn(Element.prototype, 'getBoundingClientRect');
    scanServer();
    const user = open();
    await user.click(await screen.findByRole('button', { name: 'Critical 1' }));
    await screen.findByText(/^1 package matches/);
    expect(button('Critical 1')).toHaveFocus();
    place.mockReturnValue({ top: -900, bottom: -500 } as DOMRect);
    await user.click(button('Medium 2'));
    await waitFor(() =>
      expect(screen.getByRole('group', { name: /^Packages/ })).toHaveFocus(),
    );
  });
  it('keeps focus in the list when a new page cannot be loaded', async () => {
    const { responses } = scanServer({
      packages: () => json(packagePage([samplePackage], { total: 21 })),
    });
    const user = open();
    await screen.findByText('Packages 1 to 1 of 21');
    responses.packages = failing;
    await user.click(button('Next page'));
    await screen.findByRole('alert');
    expect(screen.getByRole('group', { name: 'Packages' })).toHaveFocus();
  });
  it('moves a link past the end to the last page', async () => {
    scanServer({
      packages: (url) =>
        json(
          packagePage(
            url.searchParams.get('offset') === '20' ? [samplePackage] : [],
            { total: 21, offset: Number(url.searchParams.get('offset')) },
          ),
        ),
    });
    open('?offset=987');
    expect(
      await screen.findByRole('button', { name: /busybox/ }),
    ).toBeInTheDocument();
    expect(location()).toMatch(/\?offset=20$/);
  });
  it('says when nothing matches the filters', async () => {
    scanServer({
      packages: () =>
        json(
          packagePage([], {
            facets: { counts: counts(), total: 0, with_fix: 0 },
          }),
        ),
    });
    open('?has_fix=true');
    expect(await screen.findByText('No packages match.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Show all' })).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
  it.each([
    [1, 'the only package'],
    [2, 'both packages'],
    [1000, 'all 1,000 packages'],
  ])('says what was looked up for %i packages', async (count, packages) => {
    scanServer({ scan: () => json({ ...clean, package_count: count }) });
    open();
    expect(
      await screen.findByText(
        `The scanner looked up ${packages} it recognised.`,
      ),
    ).toBeInTheDocument();
  });
  it('says a clean scan had packages to look up', async () => {
    const { queries } = scanServer({ scan: () => json(clean) });
    open();
    expect(
      await screen.findByText('No known vulnerabilities found'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('The scanner looked up all 16 packages it recognised.'),
    ).toBeInTheDocument();
    expect(queries('/packages')).toEqual([]);
  });
  it('keeps the filters and the result when the list fails, and tries again', async () => {
    const { responses } = scanServer({ packages: failing, ...checked() });
    const user = open();
    await answer('Doesn’t meet “Release gate”');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Couldn’t load the packagesThe result above is still correct.',
    );
    expect(button('Critical 1')).toBeEnabled();
    responses.packages = () => json(packagePage([samplePackage]));
    await user.click(button('Try again'));
    expect(
      await screen.findByRole('button', { name: /busybox/ }),
    ).toBeInTheDocument();
    expect(document.body).not.toHaveFocus();
  });
});

describe('one open package', () => {
  const findings = (items: unknown[], total = items.length, offset = 0) =>
    json({ items, total, limit: 20, offset, mock: false });

  it('loads its vulnerabilities only when opened, with the same filters', async () => {
    const { queries } = scanServer({
      packages: () =>
        json(packagePage([{ ...samplePackage, locations: ['a', 'b'] }])),
      findings: () =>
        findings([{ ...sampleFinding, package_path: 'opt/lib/busybox' }]),
    });
    const user = open('?severity=MEDIUM&has_fix=true');
    const row = await screen.findByRole('button', { name: /busybox/ });
    expect(queries('/findings')).toEqual([]);
    await user.click(row);
    expect(row).toHaveAttribute('aria-expanded', 'true');
    const link = await screen.findByRole('link', { name: /CVE-2023-42364/ });
    expect(link).toHaveAttribute('href', sampleFinding.reference_url);
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noreferrer noopener');
    expect(screen.getByText(/^Found in/)).toHaveTextContent(
      'Found in opt/lib/busybox',
    );
    expect(screen.getByText(/installed in 2 places/)).toBeInTheDocument();
    expect(queries('/findings')).toEqual([
      {
        limit: '20',
        offset: '0',
        severity: 'MEDIUM',
        has_fix: 'true',
        sort: 'severity',
        package_type: 'alpine',
        package_name: 'busybox',
        installed_version: '1.36.1-r15',
      },
    ]);
    await user.click(row);
    expect(row).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('CVE-2023-42364')).not.toBeInTheDocument();
  });
  it('shows an ID without a safe link as plain text', async () => {
    scanServer({
      findings: () =>
        findings([
          { ...sampleFinding, reference_url: 'javascript:alert(1)' },
          { ...sampleFinding, vulnerability_id: 'CVE-2', reference_url: null },
        ]),
    });
    const user = open();
    await user.click(await screen.findByRole('button', { name: /busybox/ }));
    expect(await screen.findByText('CVE-2023-42364')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /CVE/ })).not.toBeInTheDocument();
  });
  it('adds 20 at a time and moves focus when everything is listed', async () => {
    const all = Array.from({ length: 45 }, (_, index) => ({
      ...sampleFinding,
      vulnerability_id: `CVE-${index}`,
    }));
    const { responses } = scanServer({
      findings: (url) => {
        const offset = Number(url.searchParams.get('offset'));
        return findings(all.slice(offset, offset + 20), 45, offset);
      },
    });
    const working = responses.findings;
    const user = open();
    await user.click(await screen.findByRole('button', { name: /busybox/ }));
    await user.click(
      await screen.findByRole('button', { name: 'Show 20 more' }),
    );
    const last = await screen.findByRole('button', { name: 'Show 5 more' });
    expect(last).toHaveFocus();
    expect(
      screen.getByText('Showing 40 of 45 in this package'),
    ).toBeInTheDocument();
    responses.findings = failing;
    await user.click(last);
    await screen.findByText(
      'Couldn’t load the vulnerabilities in this package',
    );
    expect(screen.getByText('CVE-39')).toBeInTheDocument();
    responses.findings = working;
    await user.click(button('Try again'));
    expect(await screen.findByText('CVE-44')).toBeInTheDocument();
    expect(screen.getByText('Showing 45 of 45 in this package')).toHaveFocus();
    expect(screen.queryByRole('button', { name: /more$/ })).toBeNull();
  });
  it('keeps the rest of the list when one package fails, and tries again', async () => {
    const { responses } = scanServer({ findings: failing });
    const user = open();
    await user.click(await screen.findByRole('button', { name: /busybox/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /The rest of the list still works\.$/,
    );
    responses.findings = () => findings([sampleFinding]);
    await user.click(button('Try again'));
    expect(await screen.findByText('CVE-2023-42364')).toBeInTheDocument();
  });
});

describe('policy checks', () => {
  const failed = evaluation({ counts: counts(1, 0, 2) });
  const otherVersion = {
    ...version,
    policy_id: otherPolicyId,
    policy_version_id: '11111111-1111-4111-8111-111111111111',
  };
  const otherVersion2 = {
    ...secondVersion,
    policy_id: otherPolicyId,
    policy_version_id: '22222222-2222-4222-8222-222222222222',
  };
  const twoPolicies = {
    policies: () => page([policy, otherPolicy]),
    versions: {
      [policy.policy_id]: [version],
      [otherPolicyId]: [otherVersion2, otherVersion],
    },
  };

  /** The button, once the policy's rules are loaded. */
  async function ready(place: HTMLElement, name = 'Check against policy') {
    const check = await within(place).findByRole('button', { name });
    await waitFor(() =>
      expect(check).toHaveAttribute('aria-disabled', 'false'),
    );
    return check;
  }

  it('checks from the box, moves focus to the result and sends one request', async () => {
    const result = deferred();
    const { posts, responses } = scanServer({ check: () => result.promise });
    const user = open();
    const box = await answer('Not checked against a policy yet');
    expect(
      await within(box).findByText(
        'Allows no critical, up to 5 high and no unknown severity. Requires a software list.',
      ),
    ).toBeInTheDocument();
    const check = within(box).getByRole('button', {
      name: 'Check against policy',
    });
    await user.dblClick(check);
    expect(check).toHaveTextContent('Checking…');
    expect(check).toHaveFocus();
    responses.evaluations = () => page([failed]);
    await act(async () => result.resolve(json(failed)));
    expect(await answer('Doesn’t meet “Release gate”')).toHaveFocus();
    expect(posts().map(({ body }) => body)).toEqual([
      { policy_version_id: version.policy_version_id },
    ]);
    // Focus already reads the result out.
    expect(announced()).not.toMatch(/Doesn’t meet/);
  });
  it('explains a check that did not finish and can try again', async () => {
    const { responses } = scanServer();
    const user = open();
    const box = await answer('Not checked against a policy yet');
    const check = within(box).getByRole('button', {
      name: 'Check against policy',
    });
    await waitFor(() =>
      expect(check).toHaveAttribute('aria-disabled', 'false'),
    );
    await user.click(check);
    expect(await within(box).findByRole('alert')).toHaveTextContent(
      'The check didn’t finish, so there is no result. Try again.',
    );
    expect(check).toHaveFocus();
    responses.check = () => json(evaluation());
    responses.evaluations = () => page([evaluation()]);
    await user.click(check);
    await answer('Meets “Release gate”');
  });
  it('rejects a result that belongs to another scan', async () => {
    scanServer({
      check: () => json(evaluation({ scan_id: otherPolicyId })),
    });
    const user = open();
    const box = await answer('Not checked against a policy yet');
    const check = within(box).getByRole('button', {
      name: 'Check against policy',
    });
    await waitFor(() =>
      expect(check).toHaveAttribute('aria-disabled', 'false'),
    );
    await user.click(check);
    expect(await within(box).findByRole('alert')).toBeInTheDocument();
  });
  it('shows a decision that was saved although its answer got lost', async () => {
    const { responses, queries, posts } = scanServer({
      check: () => {
        responses.evaluations = () => page([failed]);
        return Promise.reject(new TypeError('connection lost'));
      },
    });
    const user = open();
    const box = await answer('Not checked against a policy yet');
    await user.click(await ready(box));
    expect(await answer('Doesn’t meet “Release gate”')).toHaveFocus();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(posts()).toHaveLength(1);
    // Once for the page, and once more after the lost answer.
    expect(queries('/evaluations').filter((query) => query.sort)).toHaveLength(
      2,
    );
  });
  const unfinished =
    'The check didn’t finish, so there is no result. Try again.';
  const unknown =
    'Lost contact, so we don’t know whether the check finished. Try again: if it did, you’ll see that result.';
  const noReply = () => Promise.reject(new TypeError('connection lost'));
  const nothing = () => page([]);
  it.each([
    ['no reply, and nothing is saved', noReply, nothing, 2, unknown],
    ['no reply, and the saved checks fail', noReply, failing, 2, unknown],
    ['a proxy without a reply', () => json({}, 504), nothing, 2, unknown],
    ['503, and nothing is saved', failing, nothing, 2, unfinished],
    ['503, and the saved checks fail', failing, failing, 2, unknown],
    ['409', () => json({}, 409), () => page([failed]), 1, unfinished],
  ])(
    'explains a check that ended with %s',
    async (_, check, reload, loads, problem) => {
      const { responses, queries } = scanServer({
        check: () => {
          responses.evaluations = reload;
          return check();
        },
      });
      const user = open();
      const box = await answer('Not checked against a policy yet');
      const pressed = await ready(box);
      await user.click(pressed);
      expect((await within(box).findByRole('alert')).textContent).toBe(problem);
      expect(pressed).toHaveFocus();
      expect(
        queries('/evaluations').filter((query) => query.sort),
      ).toHaveLength(loads);
    },
  );
  it('does not take an earlier decision for the lost one', async () => {
    scanServer(checked(evaluation({ evaluator_version: 1 })));
    const user = open('?tab=checks');
    await screen.findByRole('option', { name: 'Version 1' });
    await user.click(button('Check against policy'));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /^The check didn’t finish/,
    );
  });
  it.each([
    ['a 409', () => json({}, 409), unfinished],
    ['a lost reply', noReply, unknown],
  ])(
    'does not read an earlier pass out again after %s',
    async (_, check, problem) => {
      const { responses } = scanServer({
        ...checked(evaluation()),
        ...twoPolicies,
        check,
      });
      const user = open('?tab=checks');
      await answer('Meets “Release gate”');
      const panel = screen.getByRole('tabpanel', { name: 'Policy checks' });
      await user.click(await ready(panel));
      expect(await screen.findByRole('alert')).toHaveTextContent(problem);
      expect(announced()).not.toMatch(/Meets|Met/);

      // The same after a check that did finish.
      const other = evaluation({
        evaluation_id: '33333333-3333-4333-8333-333333333333',
        policy_id: otherPolicyId,
        policy_name: 'Other gate',
        policy_version_id: otherVersion2.policy_version_id,
        version_number: 2,
      });
      responses.check = () => json(other);
      responses.evaluations = () => page([evaluation(), other]);
      await user.click(await ready(panel));
      await waitFor(() =>
        expect(announced()).toMatch(/Meets “Other gate”, version 2/),
      );
      responses.check = check;
      await user.selectOptions(
        screen.getByRole('combobox', { name: 'Check against another policy' }),
        'Other gate',
      );
      await user.selectOptions(
        await screen.findByRole('combobox', { name: 'Version' }),
        'Version 1',
      );
      await user.click(await ready(panel));
      expect(await screen.findByRole('alert')).toHaveTextContent(problem);
      expect(announced()).not.toMatch(/Meets|Met/);
    },
  );
  it('offers a check only when the versions are loaded too', async () => {
    const versions = deferred();
    const { queries } = scanServer({ versions: () => versions.promise });
    open('?tab=checks');
    await waitFor(() => expect(queries('/versions')).toHaveLength(1));
    await answer('Loading the policy result');
    expect(await screen.findByText('No policy checks yet')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Check against policy' }),
    ).not.toBeInTheDocument();
    await act(async () => versions.resolve(page([secondVersion, version])));
    const box = await answer('Not checked against a policy yet');
    expect(within(box).getByLabelText('Version')).toBeInTheDocument();
    expect(
      screen.getAllByRole('button', { name: 'Check against policy' }),
    ).toHaveLength(2);
  });
  it('says when the versions fail to load, and tries again', async () => {
    const { responses } = scanServer({ versions: failing });
    const user = open();
    const box = await answer('Not checked against a policy yet');
    expect(within(box).getByRole('alert')).toHaveTextContent(
      'Couldn’t load your policiesYou can still see the vulnerabilities.',
    );
    responses.versions = () => page([version]);
    await user.click(within(box).getByRole('button', { name: 'Try again' }));
    expect(await ready(box)).toBeInTheDocument();
    expect(box).toHaveFocus();
  });
  it('does not wait for policies that an old scan can’t be checked against', async () => {
    scanServer({
      scan: () =>
        json({ ...completedScan, completed_at: '2020-01-01T00:00:00Z' }),
      policies: () => deferred().promise,
    });
    open();
    const box = await answer('Not checked against a policy yet');
    expect(
      within(box).getByRole('link', { name: 'Scan again' }),
    ).toBeInTheDocument();
  });
  it('keeps focus in the tab when the saved checks fail after a check', async () => {
    const { responses } = scanServer({ check: () => json(failed) });
    const user = open('?tab=checks');
    const panel = await screen.findByRole('tabpanel', {
      name: 'Policy checks',
    });
    const check = await ready(panel);
    responses.evaluations = failing;
    await user.click(check);
    expect(await within(panel).findByRole('alert')).toHaveTextContent(
      'Couldn’t load the policy checks',
    );
    expect(panel).toHaveFocus();
    // Trying again from the box leaves focus there.
    responses.evaluations = () => page([failed]);
    const box = await answer('Couldn’t load the policy result');
    await user.click(within(box).getByRole('button', { name: 'Try again' }));
    expect(await answer('Doesn’t meet “Release gate”')).toHaveFocus();
    expect(announced()).toMatch(/Doesn’t meet “Release gate”$/m);
  });
  it('ties a failed check to its version, and keeps a choice made meanwhile', async () => {
    const result = deferred();
    scanServer({
      ...checked(failed),
      ...twoPolicies,
      check: () => result.promise,
    });
    const user = open('?tab=checks');
    const versions = await screen.findByRole('combobox', { name: 'Version' });
    await user.click(button('Check against policy'));
    expect(button('Checking…')).toBeInTheDocument();
    await user.selectOptions(versions, 'Version 1');
    // Another version isn't being checked, but has to wait.
    expect(button('Check against policy')).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await act(async () => result.resolve(json({}, 409)));
    await waitFor(() =>
      expect(button('Check against policy')).toHaveAttribute(
        'aria-disabled',
        'false',
      ),
    );
    expect(versions).toHaveDisplayValue('Version 1');
    expect(screen.getByRole('alert').textContent).toBe(
      'The check of “Other gate” version 2 didn’t finish, so there is no result. To try again, choose that version and check it.',
    );
    await user.selectOptions(versions, 'Version 2 (newest)');
    expect(screen.getByRole('alert')).toHaveTextContent(
      /^The check didn’t finish/,
    );
  });
  it.each([
    [
      'box',
      409,
      'The check of “Release gate” version 1 didn’t finish, so there is no result. To try again, choose that policy and check it.',
    ],
    [
      'box',
      504,
      'Lost contact, so we don’t know whether the check of “Release gate” version 1 finished. To find out, choose that policy and check it again.',
    ],
    [
      'tab',
      409,
      'The check of “Release gate” version 1 didn’t finish, so there is no result. To try again, choose that policy and check it.',
    ],
    [
      'tab',
      504,
      'Lost contact, so we don’t know whether the check of “Release gate” version 1 finished. To find out, choose that policy and check it again.',
    ],
  ])(
    'explains a failure in the %s (%i) after another policy was chosen',
    async (place, status, late) => {
      const first = deferred();
      const { responses } = scanServer({
        ...twoPolicies,
        check: () => first.promise,
      });
      const user = open('?tab=checks');
      const box = await answer('Not checked against a policy yet');
      const here =
        place === 'box'
          ? box
          : screen.getByRole('tabpanel', { name: 'Policy checks' });
      await user.click(await ready(here));
      const menu = within(here).getAllByRole('combobox')[0];
      await user.selectOptions(menu, 'Other gate');
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      await act(async () => first.resolve(json({}, status)));
      expect((await within(here).findByRole('alert')).textContent).toBe(late);
      expect(screen.getAllByRole('alert')).toHaveLength(1);
      // The message of the chosen policy takes over, and makes way again.
      await user.selectOptions(menu, 'Release gate');
      await waitFor(() =>
        expect(screen.getByRole('alert').textContent).toBe(
          status === 409 ? unfinished : unknown,
        ),
      );
      await user.selectOptions(menu, 'Other gate');
      expect(screen.getByRole('alert').textContent).toBe(late);
      responses.check = () => deferred().promise;
      await user.click(await ready(here));
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    },
  );
  it.each(['box', 'tab'])(
    'keeps the late failure in the %s when the chosen policy does not load',
    async (place) => {
      const result = deferred();
      const { responses } = scanServer({
        ...twoPolicies,
        check: () => result.promise,
      });
      const user = open('?tab=checks');
      const box = await answer('Not checked against a policy yet');
      const here =
        place === 'box'
          ? box
          : screen.getByRole('tabpanel', { name: 'Policy checks' });
      await user.click(await ready(here));
      responses.versions = failing;
      await user.selectOptions(
        within(here).getAllByRole('combobox')[0],
        'Other gate',
      );
      await within(here).findByText('Couldn’t load your policies');
      await act(async () => result.resolve(json({}, 409)));
      const late =
        'The check of “Release gate” version 1 didn’t finish, so there is no result. To try again, choose that policy and check it.';
      expect(await screen.findAllByText(late)).toHaveLength(1);
      expect(within(here).getByText(late).closest('p')).toHaveAttribute(
        'role',
        'alert',
      );
      responses.versions = twoPolicies.versions;
      await user.click(within(here).getByRole('button', { name: 'Try again' }));
      await ready(here);
      expect(within(here).getByText(late)).toBeInTheDocument();
    },
  );
  it.each([
    ['a 409', 409, unfinished],
    ['a lost reply', 504, unknown],
  ])(
    'reads %s out when the tab of the check is hidden',
    async (_, status, problem) => {
      const result = deferred();
      const { responses } = scanServer({
        ...checked(evaluation()),
        ...twoPolicies,
        check: () => result.promise,
      });
      const user = open('?tab=checks');
      const panel = await screen.findByRole('tabpanel', {
        name: 'Policy checks',
      });
      await user.click(await ready(panel));
      await user.click(tab('Vulnerabilities'));
      expect(announced()).toMatch(/Checking/);
      await act(async () => result.resolve(json({}, status)));
      await waitFor(() => expect(announced()).toContain(problem));
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      await user.click(tab('Policy checks'));
      expect(screen.getByRole('alert')).toHaveTextContent(problem);
      // With the tab open, only the alert reads the next failure out.
      responses.check = () => json({}, 409);
      await user.click(await ready(panel));
      expect(await screen.findByRole('alert')).toHaveTextContent(unfinished);
      expect(announced()).not.toMatch(/check/);
      // Leaving the tab later doesn't repeat it.
      await user.click(tab('Vulnerabilities'));
      expect(announced()).not.toMatch(/check/);
    },
  );
  it('names the check in a hidden tab once another policy is chosen', async () => {
    const result = deferred();
    const { responses } = scanServer({
      ...twoPolicies,
      check: () => result.promise,
    });
    const user = open('?tab=checks');
    const box = await answer('Not checked against a policy yet');
    await user.click(
      await ready(screen.getByRole('tabpanel', { name: 'Policy checks' })),
    );
    await user.click(tab('Vulnerabilities'));
    await user.selectOptions(
      within(box).getByLabelText('Policy'),
      'Other gate',
    );
    await act(async () => result.resolve(json({}, 409)));
    await waitFor(() =>
      expect(announced()).toContain(
        'The check of “Release gate” version 1 didn’t finish, so there is no result. To try again, choose that policy and check it.',
      ),
    );
    // A failure in the box is an alert there.
    responses.check = () => json({}, 409);
    await user.click(await ready(box));
    expect(await within(box).findByRole('alert')).toHaveTextContent(unfinished);
    expect(announced()).not.toMatch(/check/);
  });
  it('reads a failed check of a saved policy out when its tab is hidden', async () => {
    const result = deferred();
    scanServer({
      ...checked(evaluation(newest)),
      check: () => result.promise,
    });
    const user = open('?tab=checks');
    const panel = await screen.findByRole('tabpanel', {
      name: 'Policy checks',
    });
    await user.click(await ready(panel, 'Check version 2'));
    await user.click(tab('Details'));
    await act(async () => result.resolve(json({}, 409)));
    await waitFor(() => expect(announced()).toContain(unfinished));
  });
  it('shows two policies that allow the same', async () => {
    const errors = vi.spyOn(console, 'error');
    scanServer(
      checked(
        savedCheck('list missing, older', 'Release gate'),
        savedCheck('passed, older', 'Other gate'),
      ),
    );
    open();
    const box = await answer('Didn’t meet “Release gate” version 1');
    expect(
      within(box).getAllByText(
        'Version 1 allowed its 2 critical, 23 high and 10 unknown-severity vulnerabilities.',
      ),
    ).toHaveLength(2);
    expect(errors).not.toHaveBeenCalled();
  });
  it('names an older version whose check failed after another policy was chosen', async () => {
    const result = deferred();
    scanServer({
      ...twoPolicies,
      versions: {
        [policy.policy_id]: [secondVersion, version],
        [otherPolicyId]: [otherVersion],
      },
      check: () => result.promise,
    });
    const user = open();
    const box = await answer('Not checked against a policy yet');
    await user.selectOptions(
      within(box).getByLabelText('Version'),
      'Version 1',
    );
    await user.click(await ready(box));
    await user.selectOptions(
      within(box).getByLabelText('Policy'),
      'Other gate',
    );
    await act(async () => result.resolve(json({}, 409)));
    // Its policy alone would select version 2.
    expect((await within(box).findByRole('alert')).textContent).toBe(
      'The check of “Release gate” version 1 didn’t finish, so there is no result. To try again, choose that version and check it.',
    );
  });
  it.each([
    ['loaded again', false],
    ['not loaded again', true],
  ])(
    'does not read a pass out as current when another check has no answer, %s',
    async (_, fails) => {
      const saved = [evaluation({ outcome: 'error' })];
      const passed = evaluation({
        evaluation_id: '33333333-3333-4333-8333-333333333333',
        policy_id: otherPolicyId,
        policy_name: 'Other gate',
        policy_version_id: otherVersion2.policy_version_id,
        version_number: 2,
      });
      const { responses } = scanServer({
        ...twoPolicies,
        evaluations: () => page(saved),
        check: () => json(passed),
      });
      const user = open('?tab=checks');
      const panel = await screen.findByRole('tabpanel', {
        name: 'Policy checks',
      });
      const check = await ready(panel);
      responses.evaluations = fails ? failing : () => page([...saved, passed]);
      await user.click(check);
      await waitFor(() =>
        expect(announced()).toMatch(/Met “Other gate”, version 2/),
      );
      if (fails) return;
      const box = await answer('No answer for “Release gate”');
      expect(box).toHaveTextContent(
        'Another check said it meets “Other gate”. It used the same saved data, so don’t rely on that either.',
      );
      expect(panel.querySelector('.tone-met')).toBeNull();
      expect(document.querySelector('.verdict-met')).toBeNull();
    },
  );
  it('keeps a version chosen while another one is checked', async () => {
    const result = deferred();
    const saved = [failed];
    const passed = evaluation({
      evaluation_id: '33333333-3333-4333-8333-333333333333',
      policy_id: otherPolicyId,
      policy_name: 'Other gate',
      policy_version_id: otherVersion2.policy_version_id,
      version_number: 2,
    });
    scanServer({
      ...twoPolicies,
      evaluations: () => page(saved),
      check: () => result.promise,
    });
    const user = open('?tab=checks');
    await user.click(
      await ready(
        await screen.findByRole('tabpanel', { name: 'Policy checks' }),
      ),
    );
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Version' }),
      'Version 1',
    );
    saved.push(passed);
    await act(async () => result.resolve(json(passed)));
    await screen.findByRole('heading', { name: 'Meets “Other gate”' });
    await waitFor(() =>
      expect(button('Check against policy')).toHaveAttribute(
        'aria-disabled',
        'false',
      ),
    );
    expect(
      screen.getByRole('combobox', { name: 'Check against another policy' }),
    ).toHaveDisplayValue('Other gate');
    expect(
      screen.getByRole('combobox', { name: 'Version' }),
    ).toHaveDisplayValue('Version 1');
  });
  it('asks to create a policy when there are none', async () => {
    scanServer({ policies: () => page([]) });
    open();
    const box = await answer('Not checked against a policy yet');
    expect(
      within(box).getByRole('link', { name: 'Create a policy' }),
    ).toHaveAttribute('href', '/policies');
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('suggests an unchecked policy and its newest version first', async () => {
    const saved = [failed];
    const { posts } = scanServer({
      ...twoPolicies,
      evaluations: () => page(saved),
      check: () => {
        const passed = evaluation({
          evaluation_id: '33333333-3333-4333-8333-333333333333',
          policy_id: otherPolicyId,
          policy_name: 'Other gate',
          policy_version_id: otherVersion.policy_version_id,
          latest_policy_version_id: otherVersion2.policy_version_id,
          latest_version_number: 2,
        });
        saved.push(passed);
        return json(passed);
      },
    });
    const user = open('?tab=checks');
    const menu = await screen.findByRole('combobox', {
      name: 'Check against another policy',
    });
    expect(menu).toHaveDisplayValue('Other gate');
    const versions = await screen.findByRole('combobox', { name: 'Version' });
    expect(versions).toHaveDisplayValue('Version 2 (newest)');
    expect(
      screen.getByText(/^Allows no critical, no high/),
    ).toBeInTheDocument();
    await user.selectOptions(versions, 'Version 1');
    await user.click(button('Check against policy'));
    // The menu can lose its button, so focus goes to the result.
    expect(
      await screen.findByRole('heading', {
        name: 'Met “Other gate” A newer version exists',
      }),
    ).toHaveFocus();
    expect(posts()[0].body).toEqual({
      policy_version_id: otherVersion.policy_version_id,
    });
    expect(announced()).toMatch(/Met “Other gate”, version 1/);
    // The leading answer stays, and mentions the new check.
    expect(await answer('Doesn’t meet “Release gate”')).toHaveTextContent(
      'It did meet “Other gate” version 1, but that policy has changed since then.',
    );
  });
  it.each([
    ['box', '', 'Policy'],
    ['tab', '?tab=checks', 'Check against a policy'],
  ])(
    'keeps the version menu in the %s for a policy with one version',
    async (place, query, name) => {
      const later = deferred();
      const { responses } = scanServer({
        policies: () => page([otherPolicy, policy]),
        versions: twoPolicies.versions,
      });
      const user = open(query);
      const here =
        place === 'box'
          ? await answer('Not checked against a policy yet')
          : await screen.findByRole('tabpanel', { name: 'Policy checks' });
      const check = await ready(here);
      const versions = within(here).getByRole('combobox', { name: 'Version' });
      const choices = () =>
        within(versions)
          .getAllByRole('option')
          .map((option) => option.textContent);
      expect(choices()).toEqual(['Version 2 (newest)', 'Version 1']);
      responses.versions = () => later.promise;
      await user.selectOptions(
        within(here).getByRole('combobox', { name }),
        'Release gate',
      );
      // Not the versions of the policy that was chosen before.
      expect(choices()).toEqual(['Loading']);
      expect(check).toHaveAttribute('aria-disabled', 'true');
      await act(async () => later.resolve(page([version])));
      expect(choices()).toEqual(['Version 1']);
      expect(versions).toHaveValue(version.policy_version_id);
      expect(versions).toBeInTheDocument();
      expect(check).toHaveAttribute('aria-disabled', 'false');
      // Its name doesn't repeat the version.
      expect(
        within(here).getByRole('option', { name: 'Release gate' }),
      ).toBeInTheDocument();
    },
  );
  it('offers every policy when there are more than one page', async () => {
    const policies = Array.from({ length: 130 }, (_, index) => ({
      ...policy,
      policy_id: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
      name: `Policy ${index}`,
    }));
    scanServer({
      ...checked(failed),
      policies: (url) => {
        const offset = Number(url.searchParams.get('offset'));
        return page(policies.slice(offset, offset + 100), 130, 100, offset);
      },
    });
    open('?tab=checks');
    const menu = await screen.findByRole('combobox', {
      name: 'Check against another policy',
    });
    expect(within(menu).getAllByRole('option')).toHaveLength(130);
  });

  it('explains every rule of the first check and folds the others', async () => {
    const second = evaluation({
      evaluation_id: '33333333-3333-4333-8333-333333333333',
      policy_name: 'Other gate',
      current: false,
      rule_snapshot: {
        max_critical: 5000,
        max_high: 5,
        require_sbom: false,
        unknown_severity_action: 'ignore',
      },
      hasSbom: false,
    });
    scanServer({ evaluations: () => page([failed, second]) });
    const user = open('?tab=checks');
    const table = await screen.findByRole('table', {
      name: 'Result for each rule',
    });
    const cells = (element: HTMLElement) =>
      within(element)
        .getAllByRole('row')
        .slice(1)
        .map((row) =>
          [...row.children].map((cell) => cell.textContent).join(' / '),
        );
    expect(cells(table)).toEqual([
      'Critical / None / 1 / Not met',
      'High / Up to 5 / 0 / Met',
      'Unknown severity / None / 0 / Met',
      'Software list / Required / Saved / Met',
    ]);
    // A replaced check is in the past.
    expect(
      screen.getByRole('heading', { name: 'Met “Other gate”' }),
    ).toBeInTheDocument();
    await user.click(button('Show each rule'));
    expect(button('Hide each rule')).toHaveAttribute('aria-expanded', 'true');
    expect(cells(screen.getAllByRole('table')[1])).toEqual([
      'Critical / Up to 5,000 / 0 / Met',
      'High / Up to 5 / 0 / Met',
      'Unknown severity / Any number / 0 / Met',
      'Software list / Not required / Missing / Met',
    ]);
  });
  it('shows the rules of the check that takes the first place', async () => {
    const passed = evaluation({
      evaluation_id: '33333333-3333-4333-8333-333333333333',
      policy_id: otherPolicyId,
      policy_name: 'Other gate',
      policy_version_id: otherVersion.policy_version_id,
    });
    const { responses } = scanServer({
      ...checked(passed),
      check: () => json(failed),
    });
    const user = open('?tab=checks');
    const panel = await screen.findByRole('tabpanel', {
      name: 'Policy checks',
    });
    const names = () =>
      within(panel)
        .getAllByRole('listitem')
        .map((item) => [
          within(item).getByRole('heading').textContent,
          within(item).queryAllByRole('table').length,
          within(item).queryByRole('button')?.textContent,
        ]);
    const check = await ready(panel);
    expect(names()).toEqual([['Meets “Other gate”', 1, undefined]]);
    responses.evaluations = () => page([failed, passed]);
    await user.click(check);
    const first = ['Doesn’t meet “Release gate”', 1, undefined];
    await waitFor(() =>
      expect(names()).toEqual([
        first,
        ['Meets “Other gate”', 0, 'Show each rule'],
      ]),
    );
  });

  const newest = {
    latest_policy_version_id: secondVersion.policy_version_id,
    latest_version_number: 2,
  };
  const onNewest = evaluation({
    evaluation_id: '33333333-3333-4333-8333-333333333333',
    policy_version_id: secondVersion.policy_version_id,
    version_number: 2,
    counts: counts(0, 3),
    rule_snapshot: secondVersion.rules,
  });
  it('checks the newest version from the box', async () => {
    const { responses, posts } = scanServer({
      ...checked(evaluation(newest)),
      versions: { [policy.policy_id]: [secondVersion, version] },
    });
    const user = open();
    const box = await answer('Not checked against the newest “Release gate”');
    expect(box).toHaveClass('verdict-plain');
    const check = within(box).getByRole('button', { name: 'Check version 2' });
    await user.click(check);
    expect(await within(box).findByRole('alert')).toHaveTextContent(unfinished);
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    responses.check = () => json(onNewest);
    responses.evaluations = () =>
      page([onNewest, evaluation({ ...newest, current: false })]);
    await user.click(check);
    expect(await answer('Doesn’t meet “Release gate”')).toHaveFocus();
    expect(posts().map(({ body }) => body)).toEqual([
      { policy_version_id: secondVersion.policy_version_id },
      { policy_version_id: secondVersion.policy_version_id },
    ]);
  });
  it('moves focus to every result of the box, not only the first', async () => {
    const others = { ...newest, policy_id: otherPolicyId };
    const older = [
      evaluation(newest),
      evaluation({
        ...others,
        evaluation_id: '44444444-4444-4444-8444-444444444444',
        policy_name: 'Other gate',
        latest_policy_version_id: otherVersion2.policy_version_id,
      }),
    ];
    const newer = [
      evaluation({ ...onNewest, outcome: 'passed' }),
      evaluation({
        ...others,
        evaluation_id: '55555555-5555-4555-8555-555555555555',
        policy_name: 'Other gate',
        policy_version_id: otherVersion2.policy_version_id,
        latest_policy_version_id: otherVersion2.policy_version_id,
        version_number: 2,
      }),
    ];
    const { responses } = scanServer({ ...checked(...older) });
    const user = open();
    const first = await answer('Not checked against the newest “Release gate”');
    responses.check = () => json(newer[0]);
    responses.evaluations = () => page([older[1], newer[0]]);
    await user.click(await ready(first, 'Check version 2'));
    const box = await answer('Not checked against the newest “Other gate”');
    expect(box).toHaveFocus();
    responses.check = () => json(newer[1]);
    responses.evaluations = () => page(newer);
    await user.click(await ready(box, 'Check version 2'));
    expect(await answer('Meets “Release gate”')).toHaveFocus();
  });
  it('checks the newest version from a saved check in the tab', async () => {
    const { responses, posts } = scanServer(checked(evaluation(newest)));
    const user = open('?tab=checks');
    const title = await screen.findByRole('heading', {
      name: 'Met “Release gate” A newer version exists',
    });
    // Grey: this pass doesn't count for the newest version.
    expect(title.querySelector('.icon')).toHaveClass('tone-plain');
    const panel = screen.getByRole('tabpanel', { name: 'Policy checks' });
    const check = within(panel).getByRole('button', {
      name: 'Check version 2',
      description: 'Met “Release gate” A newer version exists',
    });
    await user.click(check);
    expect(await within(panel).findByRole('alert')).toHaveTextContent(
      unfinished,
    );
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    responses.check = () => json(onNewest);
    responses.evaluations = () =>
      page([onNewest, evaluation({ ...newest, current: false })]);
    await user.click(check);
    expect(
      await within(panel).findByRole('heading', {
        name: 'Doesn’t meet “Release gate”',
      }),
    ).toHaveFocus();
    expect(posts().at(-1)!.body).toEqual({
      policy_version_id: secondVersion.policy_version_id,
    });
    // The replaced check stays, without the offer.
    expect(
      within(panel).getByRole('heading', { name: 'Met “Release gate”' }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Check version 2' }),
    ).not.toBeInTheDocument();
  });
  it('shows the saved result instead of a check that would only repeat it', async () => {
    scanServer({
      ...checked(onNewest, evaluation({ ...newest, current: false })),
      versions: { [policy.policy_id]: [secondVersion, version] },
    });
    const user = open('?tab=checks');
    expect(
      await screen.findByText('Already checked: doesn’t meet “Release gate”.'),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Check against policy' }),
    ).not.toBeInTheDocument();
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Version' }),
      'Version 1',
    );
    expect(
      screen.getByText('Already checked: met “Release gate” version 1.'),
    ).toBeInTheDocument();
  });
  it('offers the check again if the saved one was made under older rules', async () => {
    scanServer(checked(evaluation({ evaluator_version: 1 })));
    open('?tab=checks');
    await ready(await screen.findByRole('tabpanel', { name: 'Policy checks' }));
    expect(screen.queryByText(/^Already checked/)).not.toBeInTheDocument();
  });
  it('judges the age of a result by the scan, not by the check', async () => {
    const day = 86_400_000;
    const at = (days: number) =>
      new Date(Date.now() - days * day).toISOString();
    scanServer({
      scan: () =>
        json({
          ...completedScan,
          completed_at: at(37),
          operating_system: {
            family: 'debian',
            version: '9.8',
            support_ended: true,
          },
        }),
      ...checked(
        evaluation({
          created_at: at(0),
          counts: counts(2, 23),
          rule_snapshot: { ...version.rules, max_critical: 5, max_high: 50 },
        }),
      ),
    });
    open();
    const box = await answer('Met “Release gate”, based on a 37-day-old scan');
    expect(box).toHaveClass('verdict-plain');
    expect(
      within(box).getByText(
        'That still allows its 2 critical and 23 high vulnerabilities.',
      ).tagName,
    ).toBe('STRONG');
    expect(
      within(box)
        .getByText(/^Its operating system, Debian 9\.8, no longer/)
        .closest('li'),
    ).toHaveClass('verdict-warning');
    expect(
      within(box)
        .getAllByRole('link')
        .map((link) => link.textContent),
    ).toEqual(['Scan a newer version']);
  });
  it('invites a first check in the tab', async () => {
    scanServer();
    open('?tab=checks');
    expect(await screen.findByText('No policy checks yet')).toBeInTheDocument();
    expect(
      await screen.findByRole('combobox', { name: 'Check against a policy' }),
    ).toBeInTheDocument();
    expect(
      screen.getAllByRole('option', { name: 'Release gate' }),
    ).toHaveLength(2);
  });
  it('shows a check without an answer as neither a pass nor a fail', async () => {
    scanServer(checked(evaluation({ outcome: 'error' })));
    open('?tab=checks');
    expect(await answer('No answer for “Release gate”')).toHaveTextContent(
      /neither a pass nor a fail/,
    );
    expect(
      screen.getByText(/Scan the image again to get an answer\.$/),
    ).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
  it('does not claim an image is unchecked while the checks load or fail', async () => {
    const saved = deferred();
    const { responses } = scanServer({ evaluations: () => saved.promise });
    const user = open('?tab=checks');
    expect(await answer('Loading the policy result')).toHaveTextContent(
      'The vulnerabilities are already listed below.',
    );
    await act(async () => saved.resolve(failing()));
    const box = await answer('Couldn’t load the policy result');
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Couldn’t load the policy checksSaved checks aren’t affected.',
    );
    responses.evaluations = () => page([failed]);
    await user.click(within(box).getByRole('button', { name: 'Try again' }));
    expect(await answer('Doesn’t meet “Release gate”')).toHaveFocus();
  });
  it('keeps the saved checks when the policies fail to load, and tries again', async () => {
    const { responses } = scanServer({ ...checked(failed), policies: failing });
    const user = open('?tab=checks');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Couldn’t load your policiesYou can still see the vulnerabilities.',
    );
    expect(screen.getByRole('table')).toBeInTheDocument();
    responses.policies = () => page([policy]);
    await user.click(button('Try again'));
    expect(
      await screen.findByRole('combobox', {
        name: 'Check against another policy',
      }),
    ).toBeInTheDocument();
  });
});

describe('details', () => {
  const fact = async (label: string) =>
    (await screen.findByText(label, { selector: 'dt' })).nextElementSibling;

  it('shows the saved record', async () => {
    scanServer({ sbom: () => json(availableSbom) });
    open('?tab=details');
    expect(await fact('Operating system')).toHaveTextContent('Alpine 3.20.0');
    expect(await fact('Platform')).toHaveTextContent('linux/amd64');
    expect(await fact('Scanner')).toHaveTextContent('Trivy 0.75.0');
    expect(await fact('Vulnerability data from')).toHaveTextContent(
      /^\d+ Oct 2026$/,
    );
    expect(await fact('Finished')).toHaveTextContent(/:\d\d:58$/);
    expect(await fact('Image digest')).toHaveTextContent(completedScan.digest!);
    expect(await fact('Software list checksum')).toHaveTextContent(
      availableSbom.sha256,
    );
    expect(screen.getByRole('main')).not.toHaveTextContent(/support/i);
  });
  it('says what was never recorded, and what does not exist', async () => {
    scanServer({
      scan: () =>
        json({
          ...completedScan,
          operating_system: null,
          scanner_database_metadata: { UpdatedAt: 'yesterday' },
        }),
    });
    open('?tab=details');
    for (const label of ['Operating system', 'Vulnerability data from'])
      expect(await fact(label)).toHaveTextContent('Not recorded for this scan');
  });
  it('says when the image has no operating system', async () => {
    scanServer({
      scan: () =>
        json({
          ...completedScan,
          operating_system: {
            family: null,
            version: null,
            support_ended: false,
          },
        }),
    });
    open('?tab=details');
    expect(await fact('Operating system')).toHaveTextContent('None found');
  });
  it('copies a value and says so, or says that it failed', async () => {
    scanServer();
    const user = open('?tab=details');
    const copy = await screen.findByRole('button', { name: 'Copy scan ID' });
    await user.click(copy);
    expect(await navigator.clipboard.readText()).toBe(scanId);
    expect(copy).toHaveTextContent(/^Copied/);
    vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValue(new Error());
    await user.click(copy);
    await waitFor(() => expect(copy).toHaveTextContent(/^Copy failed/));
  });
  it('downloads the saved bytes under the scan ID', async () => {
    const createObjectURL = vi.fn((blob: Blob) => {
      void blob;
      return 'blob:saved';
    });
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    let name = '';
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      name = this.download;
    });
    const bytes = '{ "bomFormat" : "CycloneDX" }\n';
    scanServer({
      sbom: () => json(availableSbom),
      download: () =>
        new Response(bytes, {
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    const user = open('?tab=details');
    expect(
      await screen.findByText(
        'Every package the scanner recognised in this image: 16 in total.',
      ),
    ).toBeInTheDocument();
    expect(screen.getByText('CycloneDX 1.7, JSON, 25 KB')).toBeInTheDocument();
    await user.click(button('Download software list'));
    await waitFor(() => expect(name).toBe(`${scanId}.cdx.json`));
    expect(await createObjectURL.mock.calls[0][0].text()).toBe(bytes);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:saved');
    expect(announced()).toMatch(/Download started/);
  });
  it('explains a failed download and keeps the button', async () => {
    scanServer({ sbom: () => json(availableSbom) });
    const user = open('?tab=details');
    await user.click(
      await screen.findByRole('button', { name: 'Download software list' }),
    );
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The download didn’t start. Try again.',
    );
    expect(button('Download software list')).toHaveFocus();
  });
  it.each([
    ['sbom_timeout', ': it took too long.'],
    ['sbom_unavailable', ': the scanner didn’t start.'],
    ['sbom_execution_failed', ': the scanner had a problem.'],
    ['sbom_output_limit', ': the list was too big.'],
    ['sbom_invalid_report', ': the list couldn’t be read.'],
    ['something_new', '.'],
  ])(
    'explains a software list that failed with %s',
    async (error_code, end) => {
      scanServer({
        sbom: () => json(failedSbom(error_code)),
      });
      open('?tab=details');
      expect(
        await screen.findByText(
          `It couldn’t be made for this scan${end} The vulnerabilities aren’t affected. Scan again to try once more.`,
        ),
      ).toBeInTheDocument();
    },
  );
  it('says when no software list was saved', async () => {
    scanServer();
    open('?tab=details');
    expect(
      await screen.findByText(
        'No software list was saved for this scan. Scan again to make one.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Download software list' }),
    ).not.toBeInTheDocument();
  });
  it('keeps the scan record when the software list cannot be read', async () => {
    scanServer({ sbom: failing });
    open('?tab=details');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /^Couldn’t load the software list/,
    );
    expect(await fact('Scan ID')).toHaveTextContent(scanId);
  });
});

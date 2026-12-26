import { act, renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { completedScan, scanId, unfinishedScan } from '../../../tests/fixtures';
import { deferred, json } from '../../../tests/policyFixtures';
import type { ScanStatus } from '../../api/types';
import { pollDelay, useScanDetails } from './useScanDetails';

const otherId = '8269d321-ba64-4208-8341-f07f072a9475';
let visibility: 'visible' | 'hidden';
beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime('2026-10-10T20:00:00Z');
  visibility = 'visible';
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(
    () => visibility,
  );
});
function report(status: ScanStatus = 'running', id = scanId) {
  const scan = status === 'completed' ? completedScan : unfinishedScan;
  return json({ ...scan, scan_id: id, status });
}
/** Answer with each response in turn, then keep repeating the last one. */
function serve(...answers: (() => Response | Promise<Response>)[]) {
  const fetcher = vi.fn(async (url: string, options: RequestInit) => {
    void url;
    void options;
    const answer = answers.length > 1 ? answers.shift()! : answers[0];
    return answer();
  });
  vi.stubGlobal('fetch', fetcher);
  return fetcher;
}
const unreachable = () => Promise.reject(new TypeError('connection lost'));
async function advance(milliseconds: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(milliseconds);
  });
}
async function show(value: 'visible' | 'hidden') {
  await act(async () => {
    visibility = value;
    document.dispatchEvent(new Event('visibilitychange'));
  });
}

describe('following a scan', () => {
  it('checks from queued to completed, then stops', async () => {
    const fetcher = serve(
      () => report('queued'),
      () => report('running'),
      () => report('completed'),
    );
    const { result } = renderHook(() => useScanDetails(scanId));
    await advance(0);
    expect(result.current.scan?.status).toBe('queued');
    await advance(2_999);
    expect(fetcher).toHaveBeenCalledTimes(1);
    await advance(1);
    expect(result.current.scan?.status).toBe('running');
    await advance(3_000);
    expect(result.current.scan?.status).toBe('completed');
    await advance(3_600_000);
    expect(fetcher).toHaveBeenCalledTimes(3);
  });
  it('checks less often the longer a scan runs', () => {
    expect(
      [0, 59_999, 60_000, 299_999, 300_000, 1_799_999, 1_800_000].map(
        pollDelay,
      ),
    ).toEqual([3_000, 3_000, 5_000, 5_000, 15_000, 15_000, 60_000]);
  });
  it('keeps checking for hours while the scan is unfinished', async () => {
    const fetcher = serve(() => report());
    renderHook(() => useScanDetails(scanId));
    await advance(3 * 3_600_000);
    fetcher.mockClear();
    await advance(60_000);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it('never has two checks running at once', async () => {
    const slow = deferred();
    const fetcher = serve(() => slow.promise);
    renderHook(() => useScanDetails(scanId));
    await advance(10_000);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it('pauses while the tab is hidden and checks at once when it is shown', async () => {
    const fetcher = serve(() => report());
    renderHook(() => useScanDetails(scanId));
    await advance(1_000);
    await show('hidden');
    await advance(600_000);
    expect(fetcher).toHaveBeenCalledTimes(1);
    await show('visible');
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('starts checking when a tab opened in the background is shown', async () => {
    visibility = 'hidden';
    const fetcher = serve(() => report());
    const { result } = renderHook(() => useScanDetails(scanId));
    await advance(60_000);
    expect(fetcher).not.toHaveBeenCalled();
    await show('visible');
    expect(result.current.scan?.status).toBe('running');
  });
  it.each(['running', 'completed'] as const)(
    'reconnects by itself after several failed checks and finds the scan %s',
    async (status) => {
      const fetcher = serve(
        () => report(),
        unreachable,
        () => json({}, 503),
        () => json({ status: 'nonsense' }),
        unreachable,
        () => report(status),
      );
      const { result } = renderHook(() => useScanDetails(scanId));
      await advance(3_000);
      const lostAt = result.current.lostContactAt;
      expect(lostAt).toBeInstanceOf(Date);
      await advance(9_000);
      expect(fetcher).toHaveBeenCalledTimes(5);
      // The notice keeps the time contact was lost, and the last known scan stays.
      expect(result.current.lostContactAt).toEqual(lostAt);
      expect(result.current.scan?.status).toBe('running');
      await advance(3_000);
      expect(result.current.lostContactAt).toBeNull();
      expect(result.current.scan?.status).toBe(status);
    },
  );
  it('stops when the scan no longer exists', async () => {
    const fetcher = serve(
      () => report(),
      () => json({}, 404),
    );
    const { result } = renderHook(() => useScanDetails(scanId));
    await advance(3_000);
    expect(result.current).toMatchObject({ scan: null, problem: 'not-found' });
    await advance(600_000);
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it.each([
    ['a missing scan', () => json({}, 404), 'not-found'],
    ['an address without a valid ID', () => json({}, 422), 'not-found'],
    ['a server error', () => json({}, 503), 'not-loaded'],
    ['no connection', unreachable, 'not-loaded'],
    ['an unexpected answer', () => json({ status: 'done' }), 'not-loaded'],
  ])('reports %s on the first load', async (_, answer, problem) => {
    const fetcher = serve(answer);
    const { result } = renderHook(() => useScanDetails(scanId));
    await advance(600_000);
    expect(result.current).toMatchObject({ scan: null, problem });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it('loads again when asked after a failed first load', async () => {
    serve(unreachable, () => report());
    const { result } = renderHook(() => useScanDetails(scanId));
    await advance(0);
    act(() => result.current.retry());
    expect(result.current.problem).toBeNull();
    await advance(0);
    expect(result.current.scan?.status).toBe('running');
  });
  it('cancels its request and timer when the page closes', async () => {
    const slow = deferred();
    const fetcher = serve(() => slow.promise);
    const { unmount } = renderHook(() => useScanDetails(scanId));
    unmount();
    expect(fetcher.mock.calls[0][1].signal?.aborted).toBe(true);
    await advance(600_000);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });
  it('never shows one scan at the address of another', async () => {
    const slow = deferred();
    serve(
      () => slow.promise,
      () => report('running', otherId),
    );
    const { result, rerender } = renderHook(({ id }) => useScanDetails(id), {
      initialProps: { id: scanId },
    });
    rerender({ id: otherId });
    await advance(0);
    slow.resolve(report('completed'));
    await advance(0);
    expect(result.current.scan?.scan_id).toBe(otherId);
    rerender({ id: scanId });
    expect(result.current.scan).toBeNull();
  });
});

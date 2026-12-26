import { useCallback, useEffect, useRef, useState } from 'react';
import { allPages, ApiError } from '../../api/client';
import { evaluateScan, listEvaluations } from '../../api/evaluations';
import { listPolicies, listPolicyVersions } from '../../api/policies';
import type { EvaluationRecord, ScanDetails } from '../../api/types';
import { useLoaded } from '../../hooks/useLoaded';
import { usesCurrentRules } from './policyWording';

/** Checks start in the answer box, from the tab's menu or at a saved check. */
export type CheckPlace = 'box' | 'tab' | 'saved';

/** One check of one policy version. */
interface Submitted {
  versionId: string;
  place: CheckPlace;
}
/** The policy of a check that was started from the menus. */
interface Chosen {
  policyId: string;
  name: string;
  newest: boolean;
}
/** Without a reply, nobody knows whether the check finished. */
export type CheckFailure = 'unfinished' | 'unknown';

/** A failure that needs to name its check, and what to choose to try again. */
export interface LateFailure {
  failure: CheckFailure;
  name: string;
  choose: 'policy' | 'version';
}

/** The API, or the proxy in front of it, never replied. */
function hasNoReply(error: ApiError) {
  return (
    error.kind === 'network' ||
    error.kind === 'timeout' ||
    error.status === 502 ||
    error.status === 504
  );
}
/** The request may have reached the API, so the decision may be saved. */
function mayBeSaved(error: unknown): error is ApiError {
  return (
    error instanceof ApiError &&
    (hasNoReply(error) ||
      error.kind === 'invalid_response' ||
      (error.status !== null && error.status >= 500))
  );
}
class OutcomeUnknown extends Error {}

const loadPolicies = (signal: AbortSignal) =>
  allPages((page) => listPolicies(page, signal));

/** Choose a policy and version, and check the scan against it. */
export function usePolicyCheck(
  scan: ScanDetails,
  evaluations: EvaluationRecord[],
  enabled: boolean,
  onStart: () => void,
  onChecked: (
    evaluation: EvaluationRecord,
    place: CheckPlace,
    /** All saved checks, if they were already loaded again. */
    saved?: EvaluationRecord[],
  ) => void | Promise<void>,
) {
  const policies = useLoaded(enabled ? loadPolicies : null);
  const [choice, setChoice] = useState<{
    policyId: string;
    versionId?: string;
  } | null>(null);
  const [checking, setChecking] = useState<Submitted | null>(null);
  const [failed, setFailed] = useState<
    (Submitted & { failure: CheckFailure; chosen?: Chosen }) | null
  >(null);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  const checked = new Set(evaluations.map((item) => item.policy_id));
  const policy =
    policies.data?.find((item) => item.policy_id === choice?.policyId) ??
    policies.data?.find((item) => !checked.has(item.policy_id)) ??
    policies.data?.[0];
  const policyId = policy?.policy_id;
  const loadVersions = useCallback(
    async (signal: AbortSignal) => {
      const versions = await allPages((page) =>
        listPolicyVersions(policyId!, page, signal),
      );
      return versions.sort((a, b) => b.version_number - a.version_number);
    },
    [policyId],
  );
  const loadedVersions = useLoaded(policyId ? loadVersions : null);
  // Otherwise they can still be the versions of the policy chosen before.
  const versions =
    loadedVersions.loading || loadedVersions.failed
      ? []
      : (loadedVersions.data ?? []);
  const version =
    versions.find((item) => item.policy_version_id === choice?.versionId) ??
    versions[0];

  async function submit(versionId: string, signal: AbortSignal) {
    try {
      const evaluation = await evaluateScan(
        scan.scan_id,
        { policy_version_id: versionId },
        signal,
      );
      if (
        evaluation.scan_id !== scan.scan_id ||
        evaluation.policy_version_id !== versionId
      )
        throw new Error('The result belongs to another check.');
      return { evaluation };
    } catch (error) {
      if (!mayBeSaved(error)) throw error;
      const known = new Set(evaluations.map((item) => item.evaluation_id));
      const saved = await listEvaluations(scan.scan_id, signal).catch(() => {
        throw new OutcomeUnknown();
      });
      const evaluation = saved.find(
        (item) =>
          item.policy_version_id === versionId &&
          !known.has(item.evaluation_id),
      );
      if (!evaluation) throw hasNoReply(error) ? new OutcomeUnknown() : error;
      return { evaluation, saved };
    }
  }
  async function check(versionId: string, place: CheckPlace) {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    const submitted = { versionId, place };
    const chosen =
      policy && version?.policy_version_id === versionId
        ? {
            policyId: policy.policy_id,
            name: `“${policy.name}” version ${version.version_number}`,
            newest: version === versions[0],
          }
        : undefined;
    setChecking(submitted);
    setFailed(null);
    onStart();
    try {
      const { evaluation, saved } = await submit(versionId, controller.signal);
      if (controller.signal.aborted) return;
      await onChecked(evaluation, place, saved);
      // Suggest the next policy, unless another one was chosen meanwhile.
      if (versionId === version?.policy_version_id)
        setChoice((current) => (current === choice ? null : current));
    } catch (error) {
      if (!controller.signal.aborted)
        setFailed({
          ...submitted,
          chosen,
          failure: error instanceof OutcomeUnknown ? 'unknown' : 'unfinished',
        });
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setChecking(null);
    }
  }

  return {
    policies: policies.data,
    /** Until the menus are complete, so that nothing in them moves later. */
    loading:
      policies.loading ||
      (loadedVersions.loading && loadedVersions.data === undefined),
    notLoaded: policies.failed || loadedVersions.failed,
    retry: policies.failed ? policies.retry : loadedVersions.retry,
    policy,
    versions,
    version,
    /** What a new check of the selected version would only return again. */
    alreadySaved: evaluations.find(
      (item) =>
        item.policy_version_id === version?.policy_version_id &&
        usesCurrentRules(item),
    ),
    choosePolicy(id: string) {
      setChoice({ policyId: id });
    },
    chooseVersion(id: string) {
      if (policyId) setChoice({ policyId, versionId: id });
    },
    check,
    /** Where the check that is running was started. */
    checking: checking?.place ?? null,
    isChecking: (versionId: string, place: CheckPlace) =>
      checking?.versionId === versionId && checking.place === place,
    /** The last check, if it gave no result. */
    failed,
    failure: (versionId: string, place: CheckPlace) =>
      failed?.versionId === versionId && failed.place === place
        ? failed.failure
        : null,
    /** The failure of a check from this menu, once something else is chosen. */
    lateFailure: (place: 'box' | 'tab'): LateFailure | null =>
      failed?.place === place &&
      failed.chosen &&
      failed.versionId !== version?.policy_version_id
        ? {
            failure: failed.failure,
            name: failed.chosen.name,
            // Choosing the policy alone would select its newest version.
            choose:
              failed.chosen.newest &&
              failed.chosen.policyId !== policy?.policy_id
                ? 'policy'
                : 'version',
          }
        : null,
  };
}
export type PolicyCheck = ReturnType<typeof usePolicyCheck>;

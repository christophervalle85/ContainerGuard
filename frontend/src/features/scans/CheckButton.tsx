import { Icon } from '../../components/Icon';
import { describeLateProblem, describeProblem } from './policyWording';
import type { CheckPlace, PolicyCheck } from './usePolicyCheck';

/** Check one policy version. */
export function CheckButton({
  check,
  versionId,
  place,
  label,
  describedBy,
}: {
  check: PolicyCheck;
  /** Undefined until it is loaded. */
  versionId: string | undefined;
  place: CheckPlace;
  label: string;
  describedBy?: string;
}) {
  return (
    <button
      type="button"
      className={place === 'box' ? 'button-primary' : 'button-secondary'}
      // Not disabled: that would drop keyboard focus while the check runs.
      aria-disabled={!versionId || check.checking !== null}
      aria-describedby={describedBy}
      onClick={() => {
        if (versionId) void check.check(versionId, place);
      }}
    >
      {versionId && check.isChecking(versionId, place) ? 'Checking…' : label}
    </button>
  );
}

function Problem({ children }: { children: string }) {
  return (
    <p className="field-error" role="alert">
      <Icon name="cross" className="icon-small" />
      <span>{children}</span>
    </p>
  );
}

/** Why the check of this version, started at this place, gave no result. */
export function CheckProblem({
  check,
  versionId,
  place,
}: {
  check: PolicyCheck;
  versionId: string | undefined;
  place: CheckPlace;
}) {
  const failure = versionId ? check.failure(versionId, place) : null;
  if (!failure) return null;
  return <Problem>{describeProblem(failure)}</Problem>;
}

/** The same for a check of another version than the one that is chosen now. */
export function LateProblem({
  check,
  place,
}: {
  check: PolicyCheck;
  place: 'box' | 'tab';
}) {
  const late = check.lateFailure(place);
  if (!late) return null;
  return <Problem>{describeLateProblem(late)}</Problem>;
}

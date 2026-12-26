import { useId } from 'react';
import type { ReactNode, Ref } from 'react';
import { Link } from 'react-router';
import { focusContainer } from '../../components/focus';
import { Icon } from '../../components/Icon';
import type { Answer } from './answer';
import { CheckButton, CheckProblem } from './CheckButton';
import type { PolicyCheck } from './usePolicyCheck';

export function AnswerBox({
  answer,
  onRetry,
  check,
  space,
  children,
  ref,
}: {
  answer: Answer;
  onRetry?: () => void;
  /** Needed for an answer that offers a check. */
  check?: PolicyCheck;
  /** What comes next. Unseen, but the box is already as high as with it. */
  space?: ReactNode;
  children?: ReactNode;
  ref?: Ref<HTMLElement>;
}) {
  const heading = useId();
  return (
    <section
      ref={ref}
      className={`verdict verdict-${answer.tone}`}
      aria-labelledby={heading}
      tabIndex={-1}
    >
      <div>
        <AnswerText
          answer={answer}
          headingId={heading}
          onRetry={onRetry}
          check={check}
        />
        {children}
      </div>
      {space && (
        <div className="verdict-space" aria-hidden="true">
          {space}
        </div>
      )}
    </section>
  );
}

/** The result, why, and what to do next. */
export function AnswerText({
  answer,
  headingId,
  onRetry,
  check,
}: {
  answer: Answer;
  headingId?: string;
  onRetry?: () => void;
  check?: PolicyCheck;
}) {
  const { action } = answer;
  const recheck = check &&
    action &&
    'versionId' in action && {
      check,
      versionId: action.versionId,
      place: 'box' as const,
    };
  return (
    <>
      <h2 id={headingId}>
        {answer.icon === 'pulse' ? (
          <span className="pulse" aria-hidden="true" />
        ) : (
          <Icon name={answer.icon} />
        )}
        <span>{answer.heading}</span>
      </h2>
      <ul>
        {answer.reasons.map((reason) => (
          <li
            key={
              typeof reason === 'string' ? reason : reason.text + reason.strong
            }
          >
            {typeof reason === 'string' ? (
              reason
            ) : (
              <>
                {reason.text} <strong>{reason.strong}</strong>
              </>
            )}
          </li>
        ))}
        {answer.warning && (
          <li className="verdict-warning">
            <Icon name="warning" />
            <span>{answer.warning}</span>
          </li>
        )}
      </ul>
      {answer.next && (
        <div className="do-next">
          <p>What to do next: {answer.next}</p>
          {action && 'to' in action && (
            <Link className="button-primary link-button" to={action.to}>
              {action.label}
            </Link>
          )}
          {recheck && <CheckButton {...recheck} label={action!.label} />}
          {action && 'retry' in action && (
            <button
              type="button"
              className="button-primary"
              onClick={(event) => {
                focusContainer(event.currentTarget);
                onRetry?.();
              }}
            >
              {action.label}
            </button>
          )}
        </div>
      )}
      {recheck && <CheckProblem {...recheck} />}
    </>
  );
}

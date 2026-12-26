import type { EvaluationRecord } from '../../api/types';
import type { IconName } from '../../components/Icon';

const looks: Record<
  EvaluationRecord['outcome'],
  { name: IconName; className: string }
> = {
  passed: { name: 'check', className: 'tone-met' },
  failed: { name: 'cross', className: 'tone-not-met' },
  error: { name: 'warning', className: 'tone-not-met' },
  nothing_to_check: { name: 'minus', className: 'tone-plain' },
};
/** The icon of a result. A pass that no longer counts is grey. */
export function outcomeLook({ outcome }: EvaluationRecord, past: boolean) {
  const look = looks[outcome];
  return past && outcome === 'passed'
    ? { ...look, className: 'tone-plain' }
    : look;
}

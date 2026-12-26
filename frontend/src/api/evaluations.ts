import { allPages, parseResponse, pageQuery, requestJson } from './client';
import { evaluationSchema, evaluationPageSchema } from './types';
import type { EvaluationRequest, EvaluationRecord } from './types';
export function evaluateScan(
  id: string,
  body: EvaluationRequest,
  signal?: AbortSignal,
): Promise<EvaluationRecord> {
  return requestJson(
    `/api/v1/scans/${encodeURIComponent(id)}/evaluations`,
    { method: 'POST', body: JSON.stringify(body), signal },
    (value) => parseResponse(evaluationSchema, value),
  );
}
/** Every saved decision, the ones that count now first. */
export function listEvaluations(
  id: string,
  signal?: AbortSignal,
): Promise<EvaluationRecord[]> {
  return allPages((page) =>
    requestJson(
      `/api/v1/scans/${encodeURIComponent(id)}/evaluations?${pageQuery(page)}&sort=leading`,
      { signal },
      (value) => parseResponse(evaluationPageSchema, value),
    ),
  );
}

import type { ReviewVerdictRecord } from '../../api/types';
import type { ExecutionModelState } from '../runExecutionModel';

export function reviewsForStep(model: ExecutionModelState, stepId: string): ReviewVerdictRecord[] {
  return Object.values(model.reviewsById ?? {}).filter(review => review.step_id === stepId);
}

export function reviewsForFinding(model: ExecutionModelState, findingId: string): ReviewVerdictRecord[] {
  const finding = model.findings.find(finding => finding.finding_id === findingId && finding.run_id === model.runId);
  if (!finding) return [];
  return Object.values(model.reviewsById ?? {}).filter(review => (!finding.step_id || review.step_id === finding.step_id)
    && (review.finding_id === findingId || finding.review_id === review.review_id && (!review.finding_id || review.finding_id === findingId)));
}

export function countReviewerDowngrades(reviews: ReviewVerdictRecord[]): number {
  return reviews.filter(review => review.verdict_delta === 'WEAKENED' || review.verdict_delta === 'REJECTED').length;
}

export function hasReviewDowngrade(details: Record<string, unknown>): boolean {
  const value = details.review;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const review = value as Record<string, unknown>;
  return review.verdict_delta === 'WEAKENED' || review.verdict_delta === 'REJECTED'
    || review.schema === 'review-concluded/1' && typeof review.claimed === 'string'
      && typeof review.effective === 'string' && review.claimed !== review.effective;
}

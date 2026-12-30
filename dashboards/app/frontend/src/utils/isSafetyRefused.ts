export function isSafetyRefused(step: { state?: string; safety_decision?: string | null } | null | undefined): boolean {
  return step?.state === 'SAFETY_DENIED' || step?.safety_decision === 'DENY' || step?.safety_decision === 'DENIED';
}

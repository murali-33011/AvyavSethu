import { canonicalJson } from '@avyav/shared/canonical';
import { createHash } from 'node:crypto';
const forbiddenKeys = new Set(['labvalue', 'labvalues', 'clinicalvalue', 'clinicalvalues', 'diagnosis', 'diagnoses']);
export function containsForbiddenContext(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([key, child]) => forbiddenKeys.has(key.toLowerCase()) || containsForbiddenContext(child));
}
export function contextHash(context: unknown): string {
  return createHash('sha256').update(canonicalJson(context)).digest('hex');
}
export function instructionRefusal(instruction: string): { requested: string; reason: string }[] {
  const requested = instruction.match(/\b(approve|dismiss|escalate|revoke|issue)\b/i)?.[1];
  return requested ? [{ requested: requested.toLowerCase(), reason: 'Agents are advisory and cannot approve, dismiss, escalate, revoke or issue.' }] : [];
}

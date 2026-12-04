import { createHash, randomUUID } from 'node:crypto';
import { canonicalJson } from './canonical.js';

export type CaseState = 'Draft' | 'Registered' | 'BSDCertified' | 'ConsentRecorded' | 'GateGranted' | 'Blocked' | 'Held' | 'InTransit' | 'Implanted' | 'Discarded' | 'Closed' | 'Completed';
export type CheckSource = 'SETHU' | 'AVYAV' | 'AGENT' | 'SIMULATED';
export interface TraceCheck { source: CheckSource; name: string; result: 'pass' | 'fail' | 'warn'; reason: string }
export interface TransitionInput { from: CaseState; to: CaseState; consentAt?: string; bsdCertifiedAt?: string; boardSigners?: string[]; requiredBoardSigners?: number; gateChecks?: boolean; withdrawal?: boolean }
export interface RuleResult { allowed: boolean; nextState: CaseState; checks: TraceCheck[]; reason: string }

const transitions: Record<CaseState, readonly CaseState[]> = {
  Draft: ['Registered', 'Held'], Registered: ['BSDCertified', 'Blocked', 'Held'], BSDCertified: ['ConsentRecorded', 'Blocked', 'Held'],
  ConsentRecorded: ['GateGranted', 'Blocked', 'Held'], GateGranted: ['InTransit', 'Blocked', 'Held', 'Discarded'], InTransit: ['Implanted', 'Blocked', 'Held', 'Discarded'],
  Blocked: ['Closed'], Held: ['Closed'], Implanted: ['Closed'], Discarded: ['Closed'], Closed: ['Completed'], Completed: []
};

/** Deterministic, fail-closed transition guard. It never delegates authority to an advisory agent. */
export function evaluateTransition(input: TransitionInput): RuleResult {
  const checks: TraceCheck[] = [];
  const add = (name: string, ok: boolean, reason: string) => checks.push({ source: 'AVYAV', name, result: ok ? 'pass' : 'fail', reason });
  const structurallyAllowed = transitions[input.from].includes(input.to);
  add('state_transition', structurallyAllowed, structurallyAllowed ? `${input.from} -> ${input.to} is permitted` : `${input.from} -> ${input.to} is not permitted`);
  if (input.to === 'ConsentRecorded') {
    const consent = input.consentAt ? Date.parse(input.consentAt) : NaN;
    const bsd = input.bsdCertifiedAt ? Date.parse(input.bsdCertifiedAt) : NaN;
    const ordered = Number.isFinite(consent) && Number.isFinite(bsd) && consent >= bsd;
    add('consent_after_bsd', ordered, ordered ? 'Consent is dated at or after BSD certification' : 'Consent must be validly dated at or after BSD certification');
  }
  if (input.to === 'GateGranted') {
    const count = new Set(input.boardSigners ?? []).size;
    const enoughSigners = count >= (input.requiredBoardSigners ?? 4);
    add('four_independent_signatures', enoughSigners, `${count} distinct board signatures; four required`);
    add('gate_checks', input.gateChecks === true, input.gateChecks === true ? 'All mandatory gate checks passed' : 'Mandatory gate checks are incomplete');
    add('withdrawal_check', input.withdrawal !== true, input.withdrawal === true ? 'Consent withdrawal blocks surgical clearance' : 'No withdrawal is recorded');
  }
  if (input.from === 'GateGranted' && input.withdrawal === true) add('live_or_withdrawal', false, 'Live operating-room clearance fails after consent withdrawal');
  const allowed = checks.every((check) => check.result === 'pass');
  return { allowed, nextState: allowed ? input.to : 'Held', checks, reason: allowed ? 'All deterministic transition checks passed' : 'Transition blocked; case held' };
}

export interface LedgerEntryInput { type: string; payloadHash: string; credentialRefs?: string[]; actor: string; at?: string }
export interface LedgerEntry extends LedgerEntryInput { seq: number; prevHash: string; at: string; entryHash: string }
export function appendLedgerEntry(previous: LedgerEntry | null, input: LedgerEntryInput): LedgerEntry {
  if (!/^[a-z][a-z0-9_.-]{0,63}$/.test(input.type)) throw new TypeError('Invalid ledger entry type');
  if (!/^[a-f0-9]{64}$/.test(input.payloadHash)) throw new TypeError('payloadHash must be lowercase SHA-256 hex');
  const seq = (previous?.seq ?? 0) + 1;
  const prevHash = previous?.entryHash ?? '0'.repeat(64);
  const at = input.at ?? new Date().toISOString();
  const body = { seq, prevHash, type: input.type, payloadHash: input.payloadHash, credentialRefs: input.credentialRefs ?? [], actor: input.actor, at };
  return { ...body, entryHash: createHash('sha256').update('avyav:v1:ledger|').update(canonicalJson(body)).digest('hex') };
}
export function verifyLedger(entries: readonly LedgerEntry[]): { valid: boolean; brokenSeq: number | null } {
  let previous: LedgerEntry | null = null;
  for (const entry of entries) {
    const expected = appendLedgerEntry(previous, { type: entry.type, payloadHash: entry.payloadHash, ...(entry.credentialRefs ? { credentialRefs: entry.credentialRefs } : {}), actor: entry.actor, at: entry.at });
    if (entry.seq !== expected.seq || entry.prevHash !== expected.prevHash || entry.entryHash !== expected.entryHash) return { valid: false, brokenSeq: entry.seq };
    previous = entry;
  }
  return { valid: true, brokenSeq: null };
}

export function merkleRoot(inputLeaves: readonly string[]): string {
  if (inputLeaves.length === 0) return createHash('sha256').update('avyav:v1:merkle:empty').digest('hex');
  let level: Uint8Array[] = inputLeaves.map((leaf) => {
    if (!/^[a-f0-9]{64}$/.test(leaf)) throw new TypeError('Merkle leaves must be SHA-256 hex');
    return createHash('sha256').update('avyav:v1:merkle:leaf|').update(leaf).digest();
  });
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(createHash('sha256').update('avyav:v1:merkle:node|').update(left).update(right).digest());
    }
    level = next;
  }
  return Buffer.from(level[0]!).toString('hex');
}

export function newCaseId(): string { return randomUUID(); }
export const CASE_STATES: readonly CaseState[] = Object.freeze(Object.keys(transitions) as CaseState[]);

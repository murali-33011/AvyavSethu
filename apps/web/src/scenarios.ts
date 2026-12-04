export const SCENARIOS = {
  S1: { title: 'Standard donation pathway', summary: 'A complete, rule-checked pathway from registration to gate review.', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] },
  S2: { title: 'Consent withdrawal', summary: 'A withdrawal blocks progression and routes alerts to accountable reviewers.', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] },
  S3: { title: 'Medical ineligibility', summary: 'A coded lab attestation triggers a gate hold and human review.', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] },
  S4: { title: 'Form 8 integrity breach', summary: 'A changed working copy is detected against the committed document hash.', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] }
} as const;
export function completedStages(state: string): number {
  const states = ['Registered','BSDCertified','ConsentRecorded','GateGranted'];
  return states.indexOf(state) + 1;
}

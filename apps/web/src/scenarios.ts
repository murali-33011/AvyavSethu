export const SCENARIOS = {
  S1: { title: 'Successful end-to-end case', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] },
  S2: { title: 'Consent withdrawal', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] },
  S3: { title: 'Medical ineligibility', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] },
  S4: { title: 'Form 8 tampering', stages: ['Registered','BSDCertified','ConsentRecorded','GateGranted'] }
} as const;
export function completedStages(state: string): number {
  const states = ['Registered','BSDCertified','ConsentRecorded','GateGranted'];
  return states.indexOf(state) + 1;
}

import { hasControlOrBidiChars, isSafeObjectRecord } from './boundary-safety.ts';

export const ACCOUNT_PANELS = [
  'connections',
  'app-permissions',
  'profile',
  'bots',
  'publisher',
] as const;

export type AccountPanel = (typeof ACCOUNT_PANELS)[number];

export interface AiPolicySummary {
  readonly byokInferenceEnabled: boolean;
  readonly dataBoundary: string;
  readonly modelOwnership: string;
}

export function parseAccountPanel(raw: unknown): AccountPanel | null {
  if (typeof raw !== 'string') return null;
  for (const panel of ACCOUNT_PANELS) {
    if (raw === panel) return panel;
  }
  return null;
}

export function parseAiPolicy(raw: unknown): AiPolicySummary | null {
  if (!isSafeObjectRecord(raw)) return null;
  const byokInferenceEnabled = Reflect.get(raw, 'byokInferenceEnabled');
  const dataBoundary = Reflect.get(raw, 'dataBoundary');
  const modelOwnership = Reflect.get(raw, 'modelOwnership');
  if (
    typeof byokInferenceEnabled !== 'boolean' ||
    typeof dataBoundary !== 'string' ||
    hasControlOrBidiChars(dataBoundary) ||
    dataBoundary.trim().length === 0 ||
    typeof modelOwnership !== 'string' ||
    hasControlOrBidiChars(modelOwnership) ||
    modelOwnership.trim().length === 0
  ) {
    return null;
  }
  return {
    byokInferenceEnabled,
    dataBoundary: dataBoundary.trim(),
    modelOwnership: modelOwnership.trim(),
  };
}

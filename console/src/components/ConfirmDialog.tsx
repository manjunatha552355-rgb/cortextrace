// ConfirmDialog (global UI rule): impact first, a mandatory reason, a typed confirmation for critical actions, and the
// note that the action is audited. Confirm stays disabled until both are right; a server refusal shows inside the dialog.
import { useState } from 'react';
import type { ConfirmDialogProps } from '../../../src/renderer/ui/contracts.ts';
import { ct } from '../strings.ts';
import { Field, FailureNotice, Modal } from './common.tsx';

export type ConfirmProps = Omit<ConfirmDialogProps, 'reasonRequired' | 'onConfirm'> & { onConfirm: (reason: string) => void | Promise<void>; children?: React.ReactNode };

/** True when the typed text matches the required phrase exactly (case and spacing matter: it names a device or a count). */
export const typedMatches = (typed: string, phrase: string | undefined) => phrase === undefined || typed === phrase;

export function ConfirmDialog({ open, title, impact, typedConfirmation, confirmLabel, destructive, onConfirm, onCancel, children }: ConfirmProps) {
  const [reason, setReason] = useState('');
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (!open) return null;
  const ok = reason.trim().length > 0 && typedMatches(typed, typedConfirmation) && !busy;
  const go = async () => {
    setBusy(true); setError(null);
    try { await onConfirm(reason.trim()); } catch (e) { setError(e); setBusy(false); }
  };
  return (
    <Modal title={title} onClose={onCancel}
      footer={<>
        <button className="btn" data-close onClick={onCancel}>{ct('confirm.cancel')}</button>
        <button className={`btn ${destructive ? 'danger-fill' : 'primary'}`} disabled={!ok} onClick={() => void go()}>{busy ? ct('common.working') : confirmLabel}</button>
      </>}>
      <h3 className="section-title">{ct('confirm.impact')}</h3>
      <ul className="impact">{impact.map((i) => <li key={i}>{i}</li>)}</ul>
      {children}
      {typedConfirmation !== undefined && (
        <Field label={ct('confirm.type_to_confirm', { phrase: typedConfirmation })}>
          {(id) => <input id={id} className="input" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />}
        </Field>
      )}
      <Field label={ct('confirm.reason')}>
        {(id) => <textarea id={id} className="input" rows={3} value={reason} maxLength={2000} onChange={(e) => setReason(e.target.value)} required aria-required="true" />}
      </Field>
      <p className="muted">{ct('confirm.audited')}</p>
      <FailureNotice error={error} />
    </Modal>
  );
}

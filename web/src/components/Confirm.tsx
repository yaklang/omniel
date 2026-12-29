import React, { useEffect, useState } from 'react';

interface Ask {
  title: string;
  body: string;
  confirm: string;
}

let show: ((a: Ask, done: (ok: boolean) => void) => void) | null = null;

/** Asks before something that cannot be undone. Resolves to false when cancelled. */
export function confirmDanger(ask: Ask): Promise<boolean> {
  return new Promise((resolve) => (show ? show(ask, resolve) : resolve(false)));
}

/** Renders the open question; mounted once in App. */
export const ConfirmHost: React.FC = () => {
  const [open, setOpen] = useState<{ ask: Ask; done: (ok: boolean) => void } | null>(null);

  useEffect(() => {
    show = (ask, done) => setOpen({ ask, done });
    return () => {
      show = null;
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') answer(false);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  });

  if (!open) return null;
  const answer = (ok: boolean) => {
    setOpen(null);
    open.done(ok);
  };
  return (
    <div className="dialog-overlay" onClick={() => answer(false)}>
      <div className="dialog" role="alertdialog" aria-modal="true" aria-label={open.ask.title} onClick={(e) => e.stopPropagation()}>
        <h2>{open.ask.title}</h2>
        <div className="text-2">{open.ask.body}</div>
        <div className="dialog-foot">
          <button type="button" className="btn" autoFocus onClick={() => answer(false)}>
            取消
          </button>
          <button type="button" className="btn btn-danger" onClick={() => answer(true)}>
            {open.ask.confirm}
          </button>
        </div>
      </div>
    </div>
  );
};

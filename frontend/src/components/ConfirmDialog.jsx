import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import Icon from './Icon.jsx';

const ConfirmContext = createContext(null);

/**
 * Themed replacement for window.confirm().
 *
 *   const confirm = useConfirm();
 *   if (!(await confirm({ title, message, confirmLabel }))) return;
 *
 * Uses the native <dialog>, which traps focus, closes on Escape and returns
 * focus to the button that opened it. Focus starts on Cancel so that pressing
 * Enter by reflex never deletes anything.
 */
export function ConfirmProvider({ children }) {
  const [request, setRequest] = useState(null); // { title, message, confirmLabel, resolve }
  const dialogRef = useRef(null);

  const confirm = useCallback(
    (options) => new Promise((resolve) => setRequest({ ...options, resolve })),
    [],
  );

  useEffect(() => {
    const el = dialogRef.current;
    if (request && el && !el.open) el.showModal();
  }, [request]);

  function settle(answer) {
    request?.resolve(answer);
    dialogRef.current?.close();
    setRequest(null);
  }

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      {request && (
        <dialog
          ref={dialogRef}
          className="dialog"
          aria-labelledby="confirm-title"
          onCancel={(e) => { e.preventDefault(); settle(false); }}
          onMouseDown={(e) => { if (e.target === dialogRef.current) settle(false); }}
        >
          {/* The body fills the dialog, so a click on the dialog itself is a
              click on the backdrop. */}
          <div className="dialog-body">
            <div className="dialog-icon"><Icon name="trash" size={20} /></div>
            <h2 id="confirm-title">{request.title}</h2>
            <p>{request.message}</p>
            <div className="dialog-actions">
              <button type="button" className="btn" onClick={() => settle(false)}>Cancel</button>
              <button type="button" className="btn btn-danger-solid" onClick={() => settle(true)}>
                {request.confirmLabel || 'Delete'}
              </button>
            </div>
          </div>
        </dialog>
      )}
    </ConfirmContext.Provider>
  );
}

export function useConfirm() {
  const ctx = useContext(ConfirmContext);
  if (!ctx) throw new Error('useConfirm must be used inside <ConfirmProvider>');
  return ctx;
}

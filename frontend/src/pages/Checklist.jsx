import { useCallback, useEffect, useMemo, useState } from 'react';
import { createTest, deleteTest, listTests, updateTest } from '../api/checklist';
import { MODULE_CATEGORY, categoryLabel } from '../api/sessions.js';
import { useConfirm } from '../components/ConfirmDialog.jsx';
import Icon from '../components/Icon.jsx';
import TopNav from '../components/TopNav.jsx';

const EMPTY_FORM = {
  test_id: '',
  category: '',
  tests: '',
  outils: '',
  commande: '',
  ref_procedure: '',
  commentaires: '',
  resultat_attendu: '',
  vulnerabilite_attendue: '',
  bonne_pratique_attendu: '',
};

// A test belongs to the module of its category. Any other value would be listed
// here but would not appear in a session.
const CATEGORIES = Object.values(MODULE_CATEGORY);

export default function Checklist() {
  const confirm = useConfirm();

  const [tests, setTests]           = useState([]);
  const [loading, setLoading]       = useState(true);
  const [error, setError]           = useState(null);
  const [formError, setFormError]   = useState(null);
  const [notice, setNotice]         = useState(null);
  const [savedId, setSavedId]       = useState(null); // row to show after a save
  const [editingId, setEditingId]   = useState(null); // null = not editing, 0 = creating, n = editing row n
  const [form, setForm]             = useState(EMPTY_FORM);
  const [busy, setBusy]             = useState(false);
  const [search, setSearch]         = useState('');
  const [filterCategory, setFilter] = useState('');

  // Refreshes the list without unmounting it, so the scroll position is kept.
  const fetchTests = useCallback(async () => {
    setError(null);
    try {
      const data = await listTests();
      setTests(data || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { fetchTests(); }, [fetchTests]);

  useEffect(() => {
    if (savedId === null) return;
    document.getElementById(`test-${savedId}`)?.scrollIntoView({ block: 'center' });
  }, [savedId]);

  useEffect(() => {
    if (!notice) return undefined;
    const timer = setTimeout(() => { setNotice(null); setSavedId(null); }, 5000);
    return () => clearTimeout(timer);
  }, [notice]);

  const categories = useMemo(() => {
    const seen = new Set();
    const out = [];
    for (const t of tests) {
      if (!seen.has(t.category)) { seen.add(t.category); out.push(t.category); }
    }
    return out;
  }, [tests]);

  const filtered = useMemo(() => {
    const s = search.trim().toLowerCase();
    return tests.filter(t => {
      if (t.id === editingId) return true; // never hide the row being edited
      if (filterCategory && t.category !== filterCategory) return false;
      if (!s) return true;
      const hay = `${t.test_id} ${t.tests} ${t.outils} ${t.vulnerabilite_attendue}`.toLowerCase();
      return hay.includes(s);
    });
  }, [tests, search, filterCategory, editingId]);

  const grouped = useMemo(() => {
    const map = new Map();
    for (const t of filtered) {
      if (!map.has(t.category)) map.set(t.category, []);
      map.get(t.category).push(t);
    }
    return map;
  }, [filtered]);

  const startCreate = () => {
    setFormError(null);
    setEditingId(0);
    setForm({
      ...EMPTY_FORM,
      category: CATEGORIES.includes(filterCategory) ? filterCategory : CATEGORIES[0],
    });
  };
  const startEdit = (t) => {
    setFormError(null);
    setEditingId(t.id);
    setForm({
      test_id: t.test_id || '',
      category: t.category || '',
      tests: t.tests || '',
      outils: t.outils || '',
      commande: t.commande || '',
      ref_procedure: t.ref_procedure || '',
      commentaires: t.commentaires || '',
      resultat_attendu: t.resultat_attendu || '',
      vulnerabilite_attendue: t.vulnerabilite_attendue || '',
      bonne_pratique_attendu: t.bonne_pratique_attendu || '',
    });
  };
  const cancelEdit = () => { setEditingId(null); setForm(EMPTY_FORM); setFormError(null); };

  const submitForm = async (e) => {
    e.preventDefault();
    const creating = editingId === 0;
    if (!creating && !form.test_id.trim()) { setFormError('The identifier is required.'); return; }
    if (!form.tests.trim()) { setFormError('The test description is required.'); return; }
    setFormError(null);
    setBusy(true);
    try {
      const saved = creating ? await createTest(form) : await updateTest(editingId, form);
      cancelEdit();
      if (creating) { setSearch(''); setFilter(''); } // a filter could hide the new test
      await fetchTests();
      setNotice(`Test #${saved.test_id} ${creating ? 'added' : 'saved'}.`);
      setSavedId(saved.id);
    } catch (err) {
      setFormError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const removeRow = async (t) => {
    const ok = await confirm({
      title: `Delete test #${t.test_id}?`,
      message: `“${t.tests}” will be removed for every user and cannot be restored. `
        + 'Findings already recorded against it are kept.',
      confirmLabel: 'Delete test',
    });
    if (!ok) return;
    setBusy(true);
    try {
      await deleteTest(t.id);
      await fetchTests();
      setSavedId(null);
      setNotice(`Test #${t.test_id} deleted.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  // One form at a time, so opening another cannot discard unsaved changes.
  const locked = busy || editingId !== null;
  const lockedTitle = editingId !== null ? 'Save or cancel the open form first' : undefined;

  const renderForm = () => (
    <ChecklistForm
      form={form}
      setForm={setForm}
      onSubmit={submitForm}
      onCancel={cancelEdit}
      busy={busy}
      error={formError}
      creating={editingId === 0}
    />
  );

  return (
    <>
      <TopNav />
      <div className="page">
        <header className="page-header">
          <div>
            <h1>Checklist</h1>
            <p>Reference tests shared by every session. Add, edit or remove them here.</p>
          </div>
          <button className="btn btn-primary" onClick={startCreate} disabled={locked} title={lockedTitle}>
            <Icon name="plus" size={17} />New test
          </button>
        </header>

        <section className="checklist-toolbar">
          <div className="search-field">
            <Icon name="search" size={18} />
            <input
              type="search"
              placeholder="Search for a test, a tool…"
              aria-label="Search the checklist"
              value={search}
              onChange={e => setSearch(e.target.value)}
            />
          </div>
          <select
            aria-label="Filter by category"
            value={filterCategory}
            onChange={e => setFilter(e.target.value)}
          >
            <option value="">All categories</option>
            {categories.map(c => <option key={c} value={c}>{categoryLabel(c)}</option>)}
          </select>
        </section>

        {error && <div className="auth-error checklist-error" role="alert">{error}</div>}
        <div className="checklist-notice" role="status">
          {notice && <span><Icon name="check" size={16} />{notice}</span>}
        </div>

        {editingId === 0 && renderForm()}

        {loading ? (
          <p className="loading"><span className="spinner" />Loading checklist…</p>
        ) : (
          <div className="checklist-groups">
            {[...grouped.entries()].map(([category, rows]) => (
              <div key={category} className="checklist-group">
                <h2 className="checklist-group-title">
                  {categoryLabel(category)}
                  <span className="count">{rows.length}</span>
                </h2>
                <div className="checklist-rows">
                  {rows.map(t => (editingId === t.id ? (
                    <div key={t.id} id={`test-${t.id}`}>{renderForm()}</div>
                  ) : (
                    <div
                      key={t.id}
                      id={`test-${t.id}`}
                      className={`checklist-row${savedId === t.id ? ' is-saved' : ''}`}
                    >
                      <div className="checklist-row-head">
                        <span className="checklist-row-id">{t.test_id}</span>
                        <span className="checklist-row-title">{t.tests}</span>
                        <span className="checklist-row-actions">
                          <button
                            className="btn btn-sm btn-ghost"
                            onClick={() => startEdit(t)}
                            disabled={locked}
                            title={lockedTitle}
                            aria-label={`Edit test ${t.test_id}`}
                          >
                            <Icon name="edit" size={14} />Edit
                          </button>
                          <button
                            className="btn btn-sm btn-ghost btn-danger"
                            onClick={() => removeRow(t)}
                            disabled={locked}
                            title={lockedTitle}
                            aria-label={`Delete test ${t.test_id}`}
                          >
                            <Icon name="trash" size={14} />Delete
                          </button>
                        </span>
                      </div>
                      <dl className="checklist-row-meta">
                        {t.outils && <><dt>Tools</dt><dd>{t.outils}</dd></>}
                        {t.commande && <><dt>Command</dt><dd><code>{t.commande}</code></dd></>}
                        {t.vulnerabilite_attendue && <><dt>Expected vulnerability</dt><dd>{t.vulnerabilite_attendue}</dd></>}
                        {t.resultat_attendu && <><dt>Expected result</dt><dd>{t.resultat_attendu}</dd></>}
                      </dl>
                    </div>
                  )))}
                </div>
              </div>
            ))}
            {grouped.size === 0 && (
              <div className="empty">
                <span className="empty-icon"><Icon name="checklist" size={22} /></span>
                <h3>No matching tests</h3>
                <p>No test matches the selected filter.</p>
              </div>
            )}
          </div>
        )}
      </div>
    </>
  );
}


function ChecklistForm({ form, setForm, onSubmit, onCancel, busy, error, creating }) {
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));
  // A category left over from an older database stays selectable for its test.
  const options = CATEGORIES.includes(form.category) ? CATEGORIES : [...CATEGORIES, form.category];
  return (
    <form className="checklist-form" onSubmit={onSubmit}>
      <h2 className="checklist-form-title">
        {creating ? 'New test' : 'Edit test'}
      </h2>
      <div className="checklist-form-grid">
        <label className="auth-field">
          <span className="auth-field-label">Identifier</span>
          <input
            value={form.test_id}
            onChange={e => set('test_id', e.target.value)}
            placeholder={creating ? 'Leave empty to number it automatically' : undefined}
            maxLength={64}
            required={!creating}
          />
        </label>
        <label className="auth-field">
          <span className="auth-field-label">Category</span>
          <select value={form.category} onChange={e => set('category', e.target.value)} required>
            {options.map(c => <option key={c} value={c}>{categoryLabel(c)}</option>)}
          </select>
        </label>
        <label className="auth-field checklist-field-wide">
          <span className="auth-field-label">Test description</span>
          <textarea rows={2} value={form.tests} onChange={e => set('tests', e.target.value)} required autoFocus />
        </label>
        {/* Textareas, not inputs: these values can span lines and an input
            would silently join them. */}
        <label className="auth-field">
          <span className="auth-field-label">Tools</span>
          <textarea rows={2} value={form.outils} onChange={e => set('outils', e.target.value)} />
        </label>
        <label className="auth-field">
          <span className="auth-field-label">Command</span>
          <textarea rows={2} className="checklist-command" spellCheck={false} value={form.commande} onChange={e => set('commande', e.target.value)} />
        </label>
        <label className="auth-field">
          <span className="auth-field-label">Procedure reference</span>
          <textarea rows={2} value={form.ref_procedure} onChange={e => set('ref_procedure', e.target.value)} />
        </label>
        <label className="auth-field">
          <span className="auth-field-label">Comments</span>
          <textarea rows={2} value={form.commentaires} onChange={e => set('commentaires', e.target.value)} />
        </label>
        <label className="auth-field checklist-field-wide">
          <span className="auth-field-label">Expected result</span>
          <textarea rows={2} value={form.resultat_attendu} onChange={e => set('resultat_attendu', e.target.value)} />
        </label>
        <label className="auth-field checklist-field-wide">
          <span className="auth-field-label">Expected vulnerability</span>
          <textarea rows={2} value={form.vulnerabilite_attendue} onChange={e => set('vulnerabilite_attendue', e.target.value)} />
        </label>
        <label className="auth-field checklist-field-wide">
          <span className="auth-field-label">Expected best practice</span>
          <textarea rows={2} value={form.bonne_pratique_attendu} onChange={e => set('bonne_pratique_attendu', e.target.value)} />
        </label>
      </div>
      {error && <div className="auth-error checklist-form-error" role="alert">{error}</div>}
      <div className="checklist-form-actions">
        <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? 'Saving…' : (creating ? 'Add test' : 'Save changes')}
        </button>
      </div>
    </form>
  );
}

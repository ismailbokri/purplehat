import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { deleteSession, listSessions } from '../api/sessions.js';
import { useConfirm } from '../components/ConfirmDialog.jsx';
import Icon from '../components/Icon.jsx';
import TopNav from '../components/TopNav.jsx';

function formatDate(iso) {
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export default function SessionList() {
  const confirm = useConfirm();
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [deletingId, setDeletingId] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    listSessions()
      .then((rows) => setSessions(Array.isArray(rows) ? rows : []))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  async function handleDelete(s) {
    const ok = await confirm({
      title: 'Delete this session?',
      message: `"${s.target}" and all its runs and findings will be deleted. This action is irreversible.`,
      confirmLabel: 'Delete session',
    });
    if (!ok) return;
    setError(null);
    setDeletingId(s.session_id);
    try {
      await deleteSession(s.session_id);
      setSessions((cur) => cur.filter((x) => x.session_id !== s.session_id));
    } catch (e) {
      setError(e.message);
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <>
    <TopNav />
    <div className="page">
      <header className="page-header">
        <h1>Pentest sessions</h1>
        <Link to="/sessions/new" className="btn btn-primary"><Icon name="plus" size={17} />New session</Link>
      </header>

      {loading && <p className="loading"><span className="spinner" />Loading sessions…</p>}
      {error && <p className="error">{error}</p>}

      {!loading && !error && sessions.length === 0 && (
        <div className="empty">
          <span className="empty-icon"><Icon name="target" size={24} /></span>
          <h3>No sessions yet</h3>
          <p>A session holds one target: its scope, tests, findings and report.</p>
          <Link to="/sessions/new" className="btn btn-primary"><Icon name="plus" size={17} />Create the first session</Link>
        </div>
      )}

      {sessions.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Target</th><th>Status</th><th>Created</th><th>Report</th>
                <th className="cell-actions" aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.session_id}>
                  <td><Link className="target-link" to={`/sessions/${s.session_id}`}>{s.target}</Link></td>
                  <td data-label="Status"><span className={`tag tag-${s.status}`}>{s.status}</span></td>
                  <td data-label="Created" className="muted">{s.created_at ? formatDate(s.created_at) : '—'}</td>
                  <td data-label="Report">
                    {s.last_report_pdf_path
                      ? <span className="tag tag-ready"><Icon name="report" size={13} />PDF available</span>
                      : <span className="muted">—</span>}
                  </td>
                  <td className="cell-actions">
                    <div className="row-actions">
                      <Link to={`/sessions/${s.session_id}`} className="btn btn-sm">Open</Link>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost btn-danger"
                        onClick={() => handleDelete(s)}
                        disabled={deletingId === s.session_id}
                        title="Delete session"
                      >
                        {deletingId === s.session_id
                          ? <span className="spinner" />
                          : <Icon name="trash" size={15} />}
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
    </>
  );
}

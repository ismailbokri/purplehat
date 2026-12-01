import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { MODULE_KEYS, MODULE_LABEL, MODULE_CATEGORY, MODULE_PHASE_CLASS } from '../api/sessions.js';
import { apiFetch } from '../api/client.js';
import Icon from '../components/Icon.jsx';
import { PHASE_ICON } from '../utils/phases.js';

export default function ModulesOverview() {
  const [testsByCategory, setTestsByCategory] = useState({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch('/checklist')
      .then((rows) => {
        const grouped = {};
        for (const t of rows || []) {
          (grouped[t.category] ||= []).push(t);
        }
        setTestsByCategory(grouped);
      })
      .catch(() => { /* leave empty */ })
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="modules-overview">
      <p className="page-intro">
        Pick a phase to open its workspace — an AI assistant on the right, and the
        execution environment (browser explorer, sandbox, exploit generation) on the
        left. When you're ready, open <strong>Reporting</strong> to review findings and
        generate the report.
      </p>

      {loading && <p className="loading"><span className="spinner" />Loading modules…</p>}

      <div className="module-grid">
        {MODULE_KEYS.map((key) => {
          const category = MODULE_CATEGORY[key];
          const total = (testsByCategory[category] || []).length;
          const phaseClass = MODULE_PHASE_CLASS[key] || '';
          return (
            <Link key={key} to={`modules/${key}`} className={`module-card ${phaseClass}`}>
              <span className="phase-icon"><Icon name={PHASE_ICON[key]} size={22} /></span>
              <h2>{MODULE_LABEL[key]}</h2>
              <p>{total} reference {total === 1 ? 'item' : 'items'}</p>
              <span className="module-card-go">Open workspace<Icon name="arrowRight" size={16} /></span>
            </Link>
          );
        })}

        {/* Reporting is a dedicated module, not a button. */}
        <Link to="report" className="module-card phase-report">
          <span className="phase-icon"><Icon name={PHASE_ICON.reporting} size={22} /></span>
          <h2>Reporting</h2>
          <p>Review findings &amp; generate the report</p>
          <span className="module-card-go">Open workspace<Icon name="arrowRight" size={16} /></span>
        </Link>
      </div>
    </div>
  );
}

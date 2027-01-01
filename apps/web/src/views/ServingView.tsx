import { useEffect, useState } from 'react';
import { useResource } from '../api';
import { Notice, Pill, postJson } from '../components';
import { Link, useSession } from '../router';
import type { ServingActive, ServingProfile, ServingProfilesResponse } from '../types';

function sourceLabel(source?: ServingActive['source']): string {
  if (source === 'saved') return 'saved runtime selection';
  if (source === 'env') return '.env default';
  if (source === 'env_fallback') return '.env fallback (saved profile unavailable)';
  if (source === 'profile') return 'allow-listed profile';
  return 'configured';
}

function HealthPill({ active }: { active: ServingActive }) {
  const health = active.health;
  if (health.ready) return <Pill tone="verified">ready</Pill>;
  if (health.reachable) return <Pill tone="attention">reachable · not ready</Pill>;
  return <Pill tone="attention">unreachable</Pill>;
}

function ProfileMeta({ profile }: { profile: ServingProfile }) {
  return <dl className="metadata serving-meta">
    <div><dt>Provider</dt><dd>{profile.provider ?? '—'}</dd></div>
    <div><dt>Model alias</dt><dd>{profile.alias ?? '—'}</dd></div>
    <div><dt>Context</dt><dd>{profile.context ?? '—'}</dd></div>
    <div><dt>Output tokens</dt><dd>{profile.output_tokens ?? '—'}</dd></div>
    <div><dt>Timeout</dt><dd>{profile.timeout != null ? `${profile.timeout}s` : '—'}</dd></div>
    <div><dt>Quantization</dt><dd>{profile.quantization || '—'}</dd></div>
  </dl>;
}

export function ServingView() {
  const session = useSession();
  const canAdmin = session.permissions.admin;
  const [revision, setRevision] = useState(0);
  const [selected, setSelected] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const active = useResource<ServingActive>('/serving/active', 0, revision);
  const profiles = useResource<ServingProfilesResponse>('/serving/profiles', 0, revision);

  useEffect(() => {
    if (selected) return;
    const fallback = active.data?.profile_id
      ?? profiles.data?.items.find(item => item.valid)?.profile_id
      ?? '';
    if (fallback) setSelected(fallback);
  }, [active.data, profiles.data, selected]);

  async function switchProfile() {
    if (!selected) return;
    setBusy('switch');
    setError('');
    setMessage('');
    try {
      const response = await postJson<ServingActive>('/serving/profile', { profile_id: selected });
      setSelected(response.profile_id ?? selected);
      setMessage(`Active inference profile set to ${response.profile_id}. New runs will use it; paused checkpoints still resolve their original profile.`);
      setRevision(value => value + 1);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy('');
    }
  }

  async function resetProfile() {
    setBusy('reset');
    setError('');
    setMessage('');
    try {
      const response = await postJson<ServingActive>('/serving/reset');
      setSelected(response.profile_id ?? '');
      setMessage(`Active inference profile reset to the .env default (${response.profile_id ?? 'configured profile'}).`);
      setRevision(value => value + 1);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy('');
    }
  }

  const activeData = active.data;
  const items = profiles.data?.items ?? [];
  const validItems = items.filter(item => item.valid);
  const isDefault = activeData?.profile_id === activeData?.env_default_profile_id && activeData?.source === 'env';
  const selectedProfile = items.find(item => item.profile_id === selected);

  return <div className="page serving-page">
    <header className="page-header">
      <div>
        <p className="eyebrow">Inference workspace</p>
        <h1>Inference profiles</h1>
        <p className="page-lede">
          Choose which operator-configured local inference profile new investigations use. Noxalyt does not start,
          stop, or reconfigure Ollama or vLLM; probe status only reads local health metadata.
        </p>
      </div>
      <div className="inline-actions">
        <button className="secondary" onClick={() => setRevision(value => value + 1)} disabled={busy !== ''}>
          Refresh status
        </button>
        <Link className="secondary button-link" to="/cases">Back to Cases</Link>
      </div>
    </header>

    {error && <Notice error>{error}</Notice>}
    {message && <Notice>{message}</Notice>}

    {active.error ? <Notice error>{active.error}</Notice> : !activeData ? <Notice>Loading active inference profile…</Notice> : <>
      {!activeData.configured ? <section className="panel serving-active-panel">
        <div className="panel-heading">
          <h2>No dynamic profile configured</h2>
          <Pill tone="attention">not configured</Pill>
        </div>
        <p className="quiet">{activeData.health.detail}</p>
        <p className="quiet">Legacy runs use the dashboard SLM settings from `.env` (`NOXALYT_SLM_MODEL`, `NOXALYT_OLLAMA_PORT`).</p>
      </section> : <>
        <section className="panel serving-active-panel" aria-label="Active inference profile">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Active profile for new runs</p>
              <h2 className="serving-active-id">{activeData.profile_id}</h2>
            </div>
            <div className="inline-actions">
              <Pill>{sourceLabel(activeData.source)}</Pill>
              <HealthPill active={activeData} />
            </div>
          </div>
          <dl className="metadata serving-meta">
            <div><dt>Provider</dt><dd>{String(activeData.profile?.provider ?? '—')}</dd></div>
            <div><dt>Model alias</dt><dd>{String(activeData.profile?.alias ?? '—')}</dd></div>
            <div><dt>Context</dt><dd>{String(activeData.profile?.context ?? '—')}</dd></div>
            <div><dt>Output tokens</dt><dd>{String(activeData.profile?.output_tokens ?? '—')}</dd></div>
            <div><dt>Timeout</dt><dd>{activeData.profile?.timeout != null ? `${String(activeData.profile.timeout)}s` : '—'}</dd></div>
            <div><dt>Local port</dt><dd>{String(activeData.profile?.port ?? '—')}</dd></div>
          </dl>
          <div className="serving-health">
            <span className="quiet">{activeData.health.detail}</span>
          </div>
          <div className="serving-identities">
            <div><span className="quiet">Serving config ID</span><code className="chip mono">{activeData.serving_config_id ?? '—'}</code></div>
            <div><span className="quiet">Profile fingerprint</span><code className="chip mono hash-wrap">{activeData.fingerprint ?? '—'}</code></div>
            <div><span className="quiet">.env default</span><code className="chip mono">{activeData.env_default_profile_id ?? '—'}</code></div>
          </div>
          <div className="inline-actions serving-actions">
            {canAdmin
              ? <button className="secondary" onClick={resetProfile} disabled={busy !== '' || isDefault}>
                {busy === 'reset' ? 'Resetting…' : 'Reset to .env default'}
              </button>
              : <Pill tone="attention">Admin role required to switch profiles</Pill>}
            {activeData.source === 'env_fallback' && <Pill tone="attention">saved profile file is missing or invalid</Pill>}
          </div>
        </section>

        <div className="serving-layout">
          <section className="panel" aria-label="Allow-listed inference profiles">
            <div className="panel-heading">
              <div>
                <h2>Allow-listed profiles</h2>
                <span className="quiet">JSON files inside `NOXALYT_SERVING_PROFILES_DIR`</span>
              </div>
              {profiles.data && <Pill>{validItems.length} valid / {items.length} files</Pill>}
            </div>
            {profiles.error ? <Notice error>{profiles.error}</Notice>
              : !profiles.data ? <Notice>Loading profiles…</Notice>
                : items.length === 0 ? <Notice>No JSON profiles were found in the configured profiles directory.</Notice>
                  : <ul className="serving-profile-list">{items.map(profile => <li key={profile.profile_id}
                    className={profile.active ? 'serving-profile-row active' : 'serving-profile-row'}>
                    <div className="serving-profile-head">
                      <label className="serving-profile-choice">
                        <input type="radio" name="serving-profile" value={profile.profile_id}
                          checked={selected === profile.profile_id}
                          disabled={!profile.valid}
                          onChange={() => setSelected(profile.profile_id)} />
                        <strong>{profile.profile_id}</strong>
                      </label>
                      <div className="inline-actions">
                        {profile.active && <Pill tone="verified">active</Pill>}
                        {!profile.valid && <Pill tone="attention">invalid</Pill>}
                        {profile.valid && <Pill>{profile.provider} · {profile.alias}</Pill>}
                      </div>
                    </div>
                    {profile.valid ? <>
                      <ProfileMeta profile={profile} />
                      {profile.fingerprint && <p className="quiet mono hash-wrap serving-fingerprint">fingerprint {profile.fingerprint}</p>}
                    </> : <Notice error>{profile.error || 'Profile could not be loaded.'}</Notice>}
                  </li>)}</ul>}
            <div className="inline-actions serving-switch-bar">
              <label className="field serving-select-field">
                <span>Profile to activate</span>
                <select value={selected} onChange={event => setSelected(event.target.value)} disabled={!canAdmin || busy !== ''}>
                  <option value="">Select a profile…</option>
                  {validItems.map(profile => <option key={profile.profile_id} value={profile.profile_id}>
                    {profile.profile_id} · {profile.provider} · {profile.alias}
                  </option>)}
                </select>
              </label>
              <button className="primary" onClick={switchProfile}
                disabled={!canAdmin || busy !== '' || !selected || !selectedProfile?.valid || selected === activeData.profile_id}>
                {busy === 'switch' ? 'Switching…' : 'Switch active profile'}
              </button>
            </div>
            {!canAdmin && <Notice>Your role is read-only for serving changes. Ask an admin to switch profiles.</Notice>}
          </section>

          <section className="panel serving-notes" aria-label="Profile behavior and safety">
            <div className="panel-heading"><h2>How profile selection behaves</h2></div>
            <ul className="plain-list">
              <li>Only JSON profile files directly inside the configured profiles directory can be selected. Arbitrary paths and remote endpoints are rejected.</li>
              <li>New workflow runs and SLM investigations snapshot the active profile; their LLMOps records keep the original `serving_config_id` and profile fingerprint.</li>
              <li>Paused workflows resume against their checkpoint&apos;s original profile fingerprint. If that allow-listed profile is unavailable, resume fails closed instead of silently switching.</li>
              <li>Switching persists in the local SQLite database and is recorded in the audit trail as `serving-profile`. Reset returns to `NOXALYT_SERVING_PROFILE` from `.env`.</li>
              <li>Health status is a metadata probe only. You remain responsible for starting and stopping Ollama/vLLM yourself.</li>
            </ul>
          </section>
        </div>
      </>}
    </>}
  </div>;
}

<script lang="ts">
  import { api, type Me } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import { stamp, relative, titleCase } from '../lib/format';

  interface SessionRow {
    id: string;
    created_at: string;
    last_seen_at: string;
    expires_at: string;
    ip: string;
    active: boolean;
    mfa_satisfied: boolean;
    current: boolean;
  }

  interface UserRow {
    id: number;
    username: string;
    display_name: string;
    email: string;
    role: string;
    status: string;
    totp_enabled: boolean;
    must_change_pw: boolean;
    last_login_at: string | null;
    created_at: string;
  }

  interface Enrollment {
    otpauth_url: string;
    qr_png_base64: string;
    secret: string;
    notice: string;
  }

  let sessions = $state<SessionRow[]>([]);
  let users = $state<UserRow[]>([]);

  // --- password change ---
  let curPw = $state('');
  let newPw = $state('');
  let confirmPw = $state('');
  let pwBusy = $state(false);

  // --- MFA enrolment ---
  let enrollment = $state<Enrollment | null>(null);
  let mfaCode = $state('');
  let mfaBusy = $state(false);
  let recoveryCodes = $state<string[]>([]);

  // --- user creation ---
  let addingUser = $state(false);
  let nUsername = $state('');
  let nPassword = $state('');
  let nRole = $state('viewer');
  let nEmail = $state('');
  let userBusy = $state(false);

  async function loadSessions() {
    try {
      const res = await api.get<{ sessions: SessionRow[] }>('/auth/sessions');
      sessions = res.sessions;
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function loadUsers() {
    if (!store.isAdmin) return;
    try {
      const res = await api.get<{ users: UserRow[] }>('/users');
      users = res.users;
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  $effect(() => {
    void loadSessions();
    void loadUsers();
  });

  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    if (newPw !== confirmPw || newPw.length < 12) return;
    pwBusy = true;
    try {
      const res = await api.post<{ other_sessions_revoked: number }>('/auth/password', {
        current_password: curPw,
        new_password: newPw,
      });
      curPw = newPw = confirmPw = '';
      store.toast(
        'ok',
        `Password changed. ${res.other_sessions_revoked} other session(s) were signed out.`,
      );
      await loadSessions();
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      pwBusy = false;
    }
  }

  async function beginEnroll() {
    mfaBusy = true;
    recoveryCodes = [];
    try {
      enrollment = await api.post<Enrollment>('/auth/mfa/enroll');
    } catch (e) {
      store.toast('error', (e as Error).message);
    } finally {
      mfaBusy = false;
    }
  }

  async function confirmEnroll(e: SubmitEvent) {
    e.preventDefault();
    if (!/^\d{6}$/.test(mfaCode.trim())) return;
    mfaBusy = true;
    try {
      const res = await api.post<{ recovery_codes: string[]; notice: string }>('/auth/mfa/confirm', {
        code: mfaCode.trim(),
      });
      recoveryCodes = res.recovery_codes;
      enrollment = null;
      mfaCode = '';
      store.toast('ok', 'MFA is now active on this account.');
      const me = await api.get<Me>('/auth/me');
      store.me = me;
    } catch (err) {
      store.toast('error', (err as Error).message);
      mfaCode = '';
    } finally {
      mfaBusy = false;
    }
  }

  async function revoke(id: string) {
    try {
      await api.del(`/auth/sessions/${id}`);
      await loadSessions();
      store.toast('info', 'Session revoked.');
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function createUser(e: SubmitEvent) {
    e.preventDefault();
    if (nUsername.trim().length < 3 || nPassword.length < 12) return;
    userBusy = true;
    try {
      await api.post('/users', {
        username: nUsername.trim(),
        password: nPassword,
        role: nRole,
        email: nEmail.trim(),
      });
      store.toast('ok', `User ${nUsername.trim()} created; they must change this password at first sign-in.`);
      nUsername = nPassword = nEmail = '';
      nRole = 'viewer';
      addingUser = false;
      await loadUsers();
    } catch (err) {
      store.toast('error', (err as Error).message);
    } finally {
      userBusy = false;
    }
  }

  async function setUserField(id: number, body: Record<string, unknown>) {
    try {
      await api.patch(`/users/${id}`, body);
      await loadUsers();
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  async function resetMfa(id: number, username: string) {
    if (!confirm(`Clear MFA for ${username}? They will have to enrol again at next sign-in, and all their sessions end now.`)) {
      return;
    }
    try {
      const res = await api.del<{ sessions_revoked: number }>(`/users/${id}/mfa`);
      store.toast('ok', `MFA cleared; ${res.sessions_revoked} session(s) revoked.`);
      await loadUsers();
    } catch (e) {
      store.toast('error', (e as Error).message);
    }
  }

  const pwReady = $derived(
    curPw.length > 0 && newPw.length >= 12 && newPw === confirmPw && !pwBusy,
  );
</script>

<div class="wrap">
  <section class="panel">
    <header><span class="title">Account</span></header>
    <div class="body pad">
      <dl class="meta">
        <div><dt>Username</dt><dd class="mono">{store.me?.username}</dd></div>
        <div><dt>Role</dt><dd>{titleCase(store.me?.role ?? '')}</dd></div>
        <div><dt>Email</dt><dd>{store.me?.email || '—'}</dd></div>
        <div><dt>Last sign-in</dt><dd class="mono">{stamp(store.me?.last_login_at)}</dd></div>
      </dl>

      <div class="divider"></div>

      <h3>Change password</h3>
      <form onsubmit={changePassword}>
        <div class="three">
          <label class="field">
            <span class="label">Current password</span>
            <input type="password" bind:value={curPw} autocomplete="current-password" />
          </label>
          <label class="field">
            <span class="label">New password</span>
            <input type="password" bind:value={newPw} autocomplete="new-password" />
          </label>
          <label class="field">
            <span class="label">Confirm</span>
            <input type="password" bind:value={confirmPw} autocomplete="new-password" />
          </label>
        </div>
        <p class="muted" style="font-size:11px;margin-bottom:var(--s2)">
          At least 12 characters. Changing it signs out every other session on this account.
        </p>
        <button class="btn primary sm" type="submit" disabled={!pwReady}>
          {#if pwBusy}<span class="spinner"></span>{/if}
          Change password
        </button>
      </form>
    </div>
  </section>

  <section class="panel">
    <header>
      <span class="title">Multi-factor authentication</span>
      <span class="spacer"></span>
      <span class="badge {store.me?.totp_enabled ? 'ok' : 'critical'}">
        {store.me?.totp_enabled ? 'enabled' : 'not enrolled'}
      </span>
    </header>
    <div class="body pad">
      {#if recoveryCodes.length}
        <div class="notice accent">
          <div>
            <strong>Store these recovery codes now.</strong> Each works once and they are never
            shown again. They are the only way in if you lose your authenticator.
          </div>
        </div>
        <pre class="codes mono">{recoveryCodes.join('\n')}</pre>
        <button
          class="btn sm"
          onclick={() => {
            void navigator.clipboard?.writeText(recoveryCodes.join('\n'));
            store.toast('info', 'Recovery codes copied to the clipboard.');
          }}
        >
          Copy codes
        </button>
      {:else if enrollment}
        <div class="enroll">
          <img src={`data:image/png;base64,${enrollment.qr_png_base64}`} alt="TOTP enrolment QR code" />
          <div class="col" style="gap:var(--s2);min-width:0">
            <p class="dim" style="font-size:11.5px">{enrollment.notice}</p>
            <label class="field">
              <span class="label">Secret (if you cannot scan)</span>
              <input type="text" value={enrollment.secret} readonly class="mono" />
            </label>
            <form onsubmit={confirmEnroll}>
              <label class="field">
                <span class="label">Code from your authenticator</span>
                <input type="text" bind:value={mfaCode} class="mono" maxlength="6" placeholder="000000" inputmode="numeric" />
              </label>
              <button class="btn primary sm" type="submit" disabled={mfaBusy || !/^\d{6}$/.test(mfaCode.trim())}>
                {#if mfaBusy}<span class="spinner"></span>{/if}
                Confirm and enable
              </button>
            </form>
          </div>
        </div>
      {:else if store.me?.totp_enabled}
        <p class="dim" style="font-size:12px">
          An authenticator is enrolled on this account.
          {store.me.remaining_recovery_codes} recovery code(s) remain.
        </p>
        {#if store.me.remaining_recovery_codes <= 2}
          <div class="notice warn">
            Few recovery codes remain. Re-enrolling generates a fresh set and replaces the current
            authenticator.
          </div>
        {/if}
        <button class="btn sm" onclick={beginEnroll} disabled={mfaBusy}>Re-enrol authenticator</button>
      {:else}
        <div class="notice warn">
          This account has no second factor. A stolen password is enough to reach everything this
          role can see.
        </div>
        <button class="btn primary sm" onclick={beginEnroll} disabled={mfaBusy} style="margin-top:var(--s2)">
          {#if mfaBusy}<span class="spinner"></span>{/if}
          Enrol authenticator
        </button>
      {/if}
    </div>
  </section>

  <section class="panel">
    <header><span class="title">Sessions</span></header>
    <div class="body">
      <table class="data">
        <thead>
          <tr>
            <th style="width:120px">IP</th>
            <th style="width:120px">Last seen</th>
            <th style="width:130px">Expires</th>
            <th style="width:80px">MFA</th>
            <th style="width:70px">State</th>
            <th style="width:80px"></th>
          </tr>
        </thead>
        <tbody>
          {#each sessions as s (s.id)}
            <tr>
              <td class="mono">{s.ip || '—'}</td>
              <td class="muted nowrap">{relative(s.last_seen_at)}</td>
              <td class="mono muted nowrap">{stamp(s.expires_at)}</td>
              <td>
                <span class="badge {s.mfa_satisfied ? 'ok' : 'high'}">
                  {s.mfa_satisfied ? 'satisfied' : 'pending'}
                </span>
              </td>
              <td>
                {#if s.current}
                  <span class="badge ok">current</span>
                {:else if s.active}
                  <span class="badge info">active</span>
                {:else}
                  <span class="badge info">ended</span>
                {/if}
              </td>
              <td>
                {#if s.active && !s.current}
                  <button class="btn ghost sm" onclick={() => revoke(s.id)}>Revoke</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>

  {#if store.isAdmin}
    <section class="panel">
      <header>
        <span class="title">Users</span>
        <span class="spacer"></span>
        <button class="btn primary sm" onclick={() => (addingUser = !addingUser)}>
          {addingUser ? 'Cancel' : 'Add user'}
        </button>
      </header>
      <div class="body">
        {#if addingUser}
          <form class="inset" onsubmit={createUser}>
            <div class="three">
              <label class="field">
                <span class="label">Username</span>
                <input type="text" bind:value={nUsername} autocapitalize="none" />
              </label>
              <label class="field">
                <span class="label">Initial password</span>
                <input type="password" bind:value={nPassword} autocomplete="new-password" />
              </label>
              <label class="field">
                <span class="label">Role</span>
                <select bind:value={nRole}>
                  <option value="viewer">Viewer — read only</option>
                  <option value="operator">Operator — can test and triage</option>
                  <option value="admin">Admin — full control</option>
                </select>
              </label>
            </div>
            <label class="field">
              <span class="label">Email <span class="muted">(optional)</span></span>
              <input type="email" bind:value={nEmail} />
            </label>
            <button class="btn primary sm" type="submit" disabled={userBusy || nUsername.trim().length < 3 || nPassword.length < 12}>
              {#if userBusy}<span class="spinner"></span>{/if}
              Create user
            </button>
          </form>
        {/if}

        <table class="data">
          <thead>
            <tr>
              <th style="width:130px">Username</th>
              <th>Name</th>
              <th style="width:110px">Role</th>
              <th style="width:80px">MFA</th>
              <th style="width:80px">Status</th>
              <th style="width:120px">Last sign-in</th>
              <th style="width:130px"></th>
            </tr>
          </thead>
          <tbody>
            {#each users as u (u.id)}
              <tr>
                <td class="mono strong">{u.username}</td>
                <td class="truncate">{u.display_name}</td>
                <td>
                  <select
                    value={u.role}
                    onchange={(e) => setUserField(u.id, { role: (e.currentTarget as HTMLSelectElement).value })}
                    disabled={u.id === store.me?.id}
                  >
                    <option value="viewer">viewer</option>
                    <option value="operator">operator</option>
                    <option value="admin">admin</option>
                  </select>
                </td>
                <td>
                  <span class="badge {u.totp_enabled ? 'ok' : 'high'}">
                    {u.totp_enabled ? 'on' : 'off'}
                  </span>
                </td>
                <td>
                  <span class="badge {u.status === 'active' ? 'ok' : 'info'}">{u.status}</span>
                </td>
                <td class="muted nowrap">{u.last_login_at ? relative(u.last_login_at) : 'never'}</td>
                <td>
                  {#if u.totp_enabled}
                    <button class="btn ghost sm" onclick={() => resetMfa(u.id, u.username)}>
                      Clear MFA
                    </button>
                  {/if}
                  {#if u.id !== store.me?.id}
                    <button
                      class="btn ghost sm"
                      onclick={() =>
                        setUserField(u.id, { status: u.status === 'active' ? 'disabled' : 'active' })}
                    >
                      {u.status === 'active' ? 'Disable' : 'Enable'}
                    </button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  <section class="panel">
    <header><span class="title">Appearance</span></header>
    <div class="body pad">
      <div class="row">
        <button class="btn sm" class:primary={store.theme === 'dark'} onclick={() => store.setTheme('dark')}>
          Dark
        </button>
        <button class="btn sm" class:primary={store.theme === 'light'} onclick={() => store.setTheme('light')}>
          Light
        </button>
        <span class="muted" style="font-size:11px">Stored in this browser only.</span>
      </div>
    </div>
  </section>
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: var(--s3);
    padding: var(--s3);
    height: 100%;
    overflow-y: auto;
  }
  .pad {
    padding: var(--s3);
  }
  .inset {
    padding: var(--s3);
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  h3 {
    margin-bottom: var(--s2);
    color: var(--text-dim);
    font-size: 11px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .divider {
    height: 1px;
    margin: var(--s3) 0;
    background: var(--border);
  }
  .three {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0 var(--s3);
  }
  dl.meta {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
    gap: 5px var(--s4);
    margin: 0;
    font-size: 11.5px;
  }
  dl.meta > div {
    display: flex;
    gap: var(--s3);
  }
  dl.meta dt {
    flex: none;
    width: 94px;
    color: var(--text-muted);
  }
  dl.meta dd {
    margin: 0;
    color: var(--text-dim);
  }
  .enroll {
    display: flex;
    gap: var(--s4);
    align-items: flex-start;
  }
  .enroll img {
    width: 150px;
    height: 150px;
    flex: none;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: #fff;
    padding: 6px;
  }
  .codes {
    margin: var(--s2) 0;
    padding: var(--s3);
    border: 1px solid var(--accent-line);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text);
    font-size: 12.5px;
    line-height: 1.7;
    letter-spacing: 0.04em;
  }

  @media (max-width: 860px) {
    .three {
      grid-template-columns: 1fr;
    }
    .enroll {
      flex-direction: column;
    }
  }
</style>

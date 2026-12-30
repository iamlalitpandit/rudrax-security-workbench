<script lang="ts">
  import { api, ApiError, setCsrfToken } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import AuthFrame from './AuthFrame.svelte';

  interface LoginResponse {
    ok: boolean;
    mfa_required: boolean;
    must_change_password: boolean;
    csrf_token: string;
  }

  let username = $state('');
  let password = $state('');
  let busy = $state(false);
  let error = $state('');
  let lockedFor = $state(0);

  const ready = $derived(username.trim().length > 0 && password.length > 0 && !busy && lockedFor === 0);

  function countdown(seconds: number) {
    lockedFor = seconds;
    const timer = window.setInterval(() => {
      lockedFor -= 1;
      if (lockedFor <= 0) window.clearInterval(timer);
    }, 1000);
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!ready) return;
    busy = true;
    error = '';
    try {
      const res = await api.post<LoginResponse>('/auth/login', {
        username: username.trim(),
        password,
      });

      // Clear the password from memory as soon as the server has accepted it.
      password = '';

      if (res.mfa_required) {
        store.mfaPending = true;
        return;
      }
      setCsrfToken(res.csrf_token);
      await store.loadSession();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          error = 'Too many attempts. Wait before trying again.';
          countdown(err.retryAfter ?? 900);
        } else if (err.status === 401) {
          // Deliberately does not say which half was wrong.
          error = 'Those credentials were not accepted.';
        } else {
          error = err.message;
        }
      } else {
        error = String(err);
      }
    } finally {
      busy = false;
    }
  }
</script>

<AuthFrame title="Sign in" subtitle="Private workbench. All access is recorded in the audit trail.">
  <form onsubmit={submit}>
    <label class="field">
      <span class="label">Username</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        type="text"
        bind:value={username}
        autocomplete="username"
        autocapitalize="none"
        spellcheck="false"
        autofocus
        required
      />
    </label>

    <label class="field">
      <span class="label">Password</span>
      <input type="password" bind:value={password} autocomplete="current-password" required />
    </label>

    {#if error}
      <div class="notice danger" style="margin-bottom:var(--s3)">
        {error}
        {#if lockedFor > 0}
          <span class="mono">({lockedFor}s)</span>
        {/if}
      </div>
    {/if}

    <button class="btn primary" type="submit" disabled={!ready} style="width:100%;height:30px">
      {#if busy}<span class="spinner"></span>{/if}
      Sign in
    </button>
  </form>

  {#snippet footer()}
    Accounts with administrative rights must present a TOTP code after the password.
  {/snippet}
</AuthFrame>

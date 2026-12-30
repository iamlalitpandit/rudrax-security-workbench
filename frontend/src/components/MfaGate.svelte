<script lang="ts">
  import { api, ApiError, setCsrfToken } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import AuthFrame from './AuthFrame.svelte';

  let code = $state('');
  let busy = $state(false);
  let error = $state('');
  let useRecovery = $state(false);

  const ready = $derived(
    !busy && (useRecovery ? code.trim().length >= 8 : /^\d{6}$/.test(code.trim())),
  );

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!ready) return;
    busy = true;
    error = '';
    try {
      const path = useRecovery ? '/auth/mfa/recovery' : '/auth/mfa';
      const res = await api.post<{ csrf_token: string; remaining_recovery_codes?: number }>(path, {
        code: code.trim(),
      });
      setCsrfToken(res.csrf_token);
      code = '';
      store.mfaPending = false;
      await store.loadSession();
      if (useRecovery && typeof res.remaining_recovery_codes === 'number') {
        store.toast(
          res.remaining_recovery_codes <= 2 ? 'warn' : 'info',
          `Recovery code accepted. ${res.remaining_recovery_codes} remaining.`,
        );
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        error = useRecovery ? 'That recovery code was not accepted.' : 'That code was not accepted.';
      } else if (err instanceof ApiError && err.status === 429) {
        error = 'Too many attempts. Wait before trying again.';
      } else {
        error = err instanceof ApiError ? err.message : String(err);
      }
      code = '';
    } finally {
      busy = false;
    }
  }

  async function cancel() {
    await store.signOut();
  }
</script>

<AuthFrame
  title="Two-factor authentication"
  subtitle={useRecovery
    ? 'Enter one of the recovery codes issued when you enrolled. Each code works once.'
    : 'Enter the six-digit code from your authenticator app.'}
>
  <form onsubmit={submit}>
    <label class="field">
      <span class="label">{useRecovery ? 'Recovery code' : 'Authentication code'}</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        type="text"
        class="mono code"
        bind:value={code}
        inputmode={useRecovery ? 'text' : 'numeric'}
        autocomplete="one-time-code"
        spellcheck="false"
        maxlength={useRecovery ? 32 : 6}
        placeholder={useRecovery ? '' : '000000'}
        autofocus
        required
      />
    </label>

    {#if error}
      <div class="notice danger" style="margin-bottom:var(--s3)">{error}</div>
    {/if}

    <button class="btn primary" type="submit" disabled={!ready} style="width:100%;height:30px">
      {#if busy}<span class="spinner"></span>{/if}
      Verify
    </button>

    <div class="row" style="margin-top:var(--s3);justify-content:space-between">
      <button
        type="button"
        class="btn ghost sm"
        onclick={() => {
          useRecovery = !useRecovery;
          code = '';
          error = '';
        }}
      >
        {useRecovery ? 'Use authenticator code' : 'Use a recovery code'}
      </button>
      <button type="button" class="btn ghost sm" onclick={cancel}>Cancel</button>
    </div>
  </form>
</AuthFrame>

<style>
  .code {
    height: 34px;
    font-size: 17px;
    letter-spacing: 0.18em;
    text-align: center;
  }
</style>

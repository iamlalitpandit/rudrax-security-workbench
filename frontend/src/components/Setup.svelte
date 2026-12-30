<script lang="ts">
  import { api, ApiError } from '../lib/api';
  import { store } from '../lib/store.svelte';
  import AuthFrame from './AuthFrame.svelte';

  let token = $state('');
  let username = $state('');
  let password = $state('');
  let confirm = $state('');
  let email = $state('');
  let busy = $state(false);
  let error = $state('');

  const mismatch = $derived(confirm.length > 0 && password !== confirm);
  const tooShort = $derived(password.length > 0 && password.length < 12);
  const ready = $derived(
    token.trim().length > 0 &&
      username.trim().length >= 3 &&
      password.length >= 12 &&
      password === confirm &&
      !busy,
  );

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!ready) return;
    busy = true;
    error = '';
    try {
      await api.post('/setup', {
        setup_token: token.trim(),
        username: username.trim(),
        password,
        email: email.trim(),
        display_name: username.trim(),
      });
      store.setupRequired = false;
      store.toast('ok', 'Administrator created. Sign in, then enrol MFA.');
    } catch (err) {
      error = err instanceof ApiError ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<AuthFrame
  title="First-run setup"
  subtitle="Create the administrator account. This screen closes as soon as an account exists."
>
  <form onsubmit={submit}>
    <label class="field">
      <span class="label">Setup token</span>
      <input
        type="text"
        bind:value={token}
        class="mono"
        autocomplete="off"
        spellcheck="false"
        placeholder="printed in the service log on first start"
        required
      />
      <span class="hint">
        Read it from the service journal, or from the setup token file on the server. It proves
        you have host access and is destroyed once this account is created.
      </span>
    </label>

    <label class="field">
      <span class="label">Username</span>
      <input type="text" bind:value={username} autocomplete="username" minlength="3" required />
    </label>

    <label class="field">
      <span class="label">Email <span class="muted">(optional)</span></span>
      <input type="email" bind:value={email} autocomplete="email" />
    </label>

    <label class="field">
      <span class="label">Password</span>
      <input type="password" bind:value={password} autocomplete="new-password" required />
      <span class="hint" class:bad={tooShort}>
        At least 12 characters. A passphrase of several words beats a short password with symbols.
      </span>
    </label>

    <label class="field">
      <span class="label">Confirm password</span>
      <input type="password" bind:value={confirm} autocomplete="new-password" required />
      {#if mismatch}<span class="hint bad">The two passwords do not match.</span>{/if}
    </label>

    {#if error}
      <div class="notice danger" style="margin-bottom:var(--s3)">{error}</div>
    {/if}

    <button class="btn primary" type="submit" disabled={!ready} style="width:100%;height:30px">
      {#if busy}<span class="spinner"></span>{/if}
      Create administrator
    </button>
  </form>

  {#snippet footer()}
    This account will be required to enrol a TOTP authenticator before it can manage projects.
  {/snippet}
</AuthFrame>

<style>
  .hint.bad {
    color: var(--critical);
  }
</style>

/**
 * Parallax Labs — Sleek Firebase Auth Modal (Google Sign-In, Email Sign-In, Sign-Up & Password Reset).
 * Gracefully shows setup notice if Firebase keys aren't configured yet.
 */

import {
  firebaseResetPassword,
  firebaseSignInEmail,
  firebaseSignInWithGoogle,
  firebaseSignUpEmail,
  friendlyFirebaseError,
  getAuthSnapshot,
} from '../auth/firebaseAuth.js?v=20261219h';
import { notify, showToast, state } from '../state.js?v=20261219h';
import { esc } from '../utils.js?v=20261219h';

export function renderAuthModal() {
  if (!state.authModalOpen) return '';
  const snap = getAuthSnapshot();
  const mode = state.authModalMode || 'signin'; // signin | signup | reset
  const fbReady = snap.firebaseReady;

  return `
    <div class="backdrop" id="auth-modal-backdrop"></div>
    <div class="palette-modal auth-modal" role="dialog" aria-label="Parallax Labs Account Sign In">
      <div style="padding:22px 24px;">
        <div class="flex-between mb-3">
          <div>
            <div class="stat-label" style="color:var(--amber);">Parallax Labs • Account Access</div>
            <h2 class="card-title" style="font-size:19px;margin-top:3px;">
              ${mode === 'signup' ? 'Create Your Account' : mode === 'reset' ? 'Reset Password' : 'Sign In to PARALLAX'}
            </h2>
          </div>
          <button class="btn btn-xs" id="auth-modal-close">Esc</button>
        </div>

        ${
          !fbReady
            ? `<div class="alert alert-amber mb-3">
                <span>!</span>
                <div class="small">
                  <strong>Firebase project not linked yet.</strong> Add <code>FIREBASE_PROJECT_ID</code>, <code>FIREBASE_API_KEY</code>, and <code>FIREBASE_APP_ID</code> to your env (or <code>src/config/firebaseConfig.js</code>) to enable Google &amp; Email/Password login.
                </div>
              </div>`
            : ''
        }

        ${state.authModalError ? `<div class="alert alert-rose mb-3"><span>!</span><div class="small">${esc(state.authModalError)}</div></div>` : ''}

        ${
          fbReady && mode !== 'reset'
            ? `<button class="btn" id="btn-fb-google" style="width:100%;padding:10px 14px;margin-bottom:14px;justify-content:center;font-weight:700;" ${state.authModalBusy ? 'disabled' : ''}>
                <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                  <path fill="#4285F4" d="M23.5 12.3c0-.8-.1-1.6-.2-2.4H12v4.5h6.5a5.5 5.5 0 0 1-2.4 3.6v3h3.9c2.3-2.1 3.5-5.2 3.5-8.7Z"/>
                  <path fill="#34A853" d="M12 24c3.2 0 6-1.1 8-2.9l-3.9-3c-1.1.7-2.5 1.2-4.1 1.2-3.1 0-5.8-2.1-6.7-5H1.3v3.1A12 12 0 0 0 12 24Z"/>
                  <path fill="#FBBC05" d="M5.3 14.3a7.2 7.2 0 0 1 0-4.6V6.6H1.3a12 12 0 0 0 0 10.8l4-3.1Z"/>
                  <path fill="#EA4335" d="M12 4.8c1.8 0 3.3.6 4.6 1.8l3.4-3.4A12 12 0 0 0 1.3 6.6l4 3.1c.9-2.9 3.6-4.9 6.7-4.9Z"/>
                </svg>
                Continue with Google
              </button>
              <div class="small muted" style="text-align:center;margin-bottom:12px;">or continue with email</div>`
            : ''
        }

        <form id="auth-modal-form" style="display:flex;flex-direction:column;gap:10px;">
          ${mode === 'signup' ? `<input class="input" id="fb-name-input" type="text" placeholder="Full name (optional)" ${!fbReady || state.authModalBusy ? 'disabled' : ''} />` : ''}
          <input class="input" id="fb-email-input" type="email" required placeholder="you@company.com" value="${esc(state.authModalEmailDraft || '')}" ${!fbReady || state.authModalBusy ? 'disabled' : ''} />
          ${mode !== 'reset' ? `<input class="input" id="fb-pass-input" type="password" required minlength="6" placeholder="Password (min 6 characters)" ${!fbReady || state.authModalBusy ? 'disabled' : ''} />` : ''}
          <button class="btn btn-primary" type="submit" style="width:100%;padding:10px 14px;" ${!fbReady || state.authModalBusy ? 'disabled' : ''}>
            ${
              state.authModalBusy
                ? '<span class="spinner" aria-hidden="true"></span> Please wait...'
                : mode === 'signup'
                  ? 'Create Free Account →'
                  : mode === 'reset'
                    ? 'Send Password Reset Email'
                    : 'Sign In →'
            }
          </button>
        </form>

        <div class="flex-between mt-3 small">
          ${
            mode === 'signin'
              ? `<button class="btn btn-xs" data-auth-mode="signup">Create account</button><button class="btn btn-xs" data-auth-mode="reset">Forgot password?</button>`
              : `<button class="btn btn-xs" data-auth-mode="signin">← Back to Sign In</button>`
          }
        </div>
        <div class="small muted mt-3" style="font-size:11px;text-align:center;">
          Secured by Google Firebase Auth • <a href="/terms" target="_blank" style="color:var(--cyan);">Terms</a> • <a href="/privacy" target="_blank" style="color:var(--cyan);">Privacy</a>
        </div>
      </div>
    </div>
  `;
}

export function bindAuthModalEvents(onAuthenticated) {
  document.getElementById('auth-modal-backdrop')?.addEventListener('click', () => {
    state.authModalOpen = false;
    state.authModalError = '';
    notify();
  });
  document.getElementById('auth-modal-close')?.addEventListener('click', () => {
    state.authModalOpen = false;
    state.authModalError = '';
    notify();
  });
  document.querySelectorAll('[data-auth-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.authModalMode = btn.dataset.authMode;
      state.authModalError = '';
      notify();
    });
  });

  document.getElementById('btn-fb-google')?.addEventListener('click', async () => {
    state.authModalBusy = true;
    state.authModalError = '';
    notify();
    try {
      const user = await firebaseSignInWithGoogle();
      state.authModalOpen = false;
      showToast(`Signed in as ${user.email || user.displayName}`, 'ok');
      if (onAuthenticated) await onAuthenticated();
    } catch (err) {
      state.authModalError = friendlyFirebaseError(err);
    } finally {
      state.authModalBusy = false;
      notify();
    }
  });

  const form = document.getElementById('auth-modal-form');
  form?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('fb-email-input')?.value?.trim() || '';
    const pass = document.getElementById('fb-pass-input')?.value || '';
    const name = document.getElementById('fb-name-input')?.value?.trim() || '';
    state.authModalEmailDraft = email;
    state.authModalBusy = true;
    state.authModalError = '';
    notify();
    try {
      const mode = state.authModalMode || 'signin';
      if (mode === 'reset') {
        await firebaseResetPassword(email);
        showToast(`Password reset email sent to ${email}`, 'ok');
        state.authModalMode = 'signin';
      } else if (mode === 'signup') {
        await firebaseSignUpEmail(email, pass, name);
        state.authModalOpen = false;
        showToast('Account created! Check your inbox to verify your email.', 'ok');
        if (onAuthenticated) await onAuthenticated();
      } else {
        await firebaseSignInEmail(email, pass);
        state.authModalOpen = false;
        showToast(`Welcome back, ${email}`, 'ok');
        if (onAuthenticated) await onAuthenticated();
      }
    } catch (err) {
      state.authModalError = friendlyFirebaseError(err);
    } finally {
      state.authModalBusy = false;
      notify();
    }
  });
}

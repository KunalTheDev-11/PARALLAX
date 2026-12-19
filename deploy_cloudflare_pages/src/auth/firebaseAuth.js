/**
 * Parallax Labs — Firebase Authentication Client (Modular SDK v11 via official Google CDN ESM).
 * Zero build step required! Works identically on localhost (FastAPI) and Cloudflare Pages (*.pages.dev).
 *
 * Supports:
 * - Google Sign-In (`signInWithPopup` with GoogleAuthProvider)
 * - Email & Password Sign-In
 * - Account Creation (Email & Password + verification email)
 * - Password Reset Email
 * - Sign Out (clears Firebase client session + backend HttpOnly cookie)
 * - Auto-attaches fresh `Authorization: Bearer <idToken>` for API calls
 */

import { STATIC_FIREBASE_CONFIG, hasFirebaseConfig } from '../config/firebaseConfig.js?v=20261219h';

const FB_VER = '11.1.0';
const FB_APP_URL = `https://www.gstatic.com/firebasejs/${FB_VER}/firebase-app.js`;
const FB_AUTH_URL = `https://www.gstatic.com/firebasejs/${FB_VER}/firebase-auth.js`;

let fbApp = null;
let fbAuth = null;
let fbSdk = null;
let initDone = false;
let currentIdToken = '';
let currentUser = null;
let activeConfig = null;
const authListeners = new Set();

export function onAuthUserChanged(fn) {
  authListeners.add(fn);
  return () => authListeners.delete(fn);
}

function emit() {
  for (const fn of authListeners) {
    try { fn(getAuthSnapshot()); } catch {}
  }
}

export function getAuthSnapshot() {
  return {
    firebaseReady: Boolean(fbAuth),
    authMode: fbAuth ? 'firebase' : 'local_email',
    user: currentUser,
    hasToken: Boolean(currentIdToken),
  };
}

export function getCurrentIdToken() {
  return currentIdToken;
}

export function getFirebaseUser() {
  return currentUser;
}

async function resolveConfig(apiBase = '') {
  try {
    const r = await fetch(`${apiBase}/api/auth/firebase-config`, { headers: { Accept: 'application/json' } });
    if (r.ok) {
      const data = await r.json();
      if (data?.enabled && hasFirebaseConfig(data.config)) return data.config;
    }
  } catch {}
  if (hasFirebaseConfig(STATIC_FIREBASE_CONFIG)) return STATIC_FIREBASE_CONFIG;
  return null;
}

async function syncBackendSession(idToken, apiBase = '') {
  try {
    await fetch(`${apiBase}/api/auth/firebase-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${idToken}` },
      body: JSON.stringify({ id_token: idToken }),
      credentials: 'include',
    });
  } catch {}
}

export async function initFirebaseAuth(apiBase = '') {
  if (initDone) return getAuthSnapshot();
  initDone = true;
  activeConfig = await resolveConfig(apiBase);
  if (!activeConfig) {
    emit();
    return getAuthSnapshot();
  }
  try {
    const [appMod, authMod] = await Promise.all([import(FB_APP_URL), import(FB_AUTH_URL)]);
    fbSdk = authMod;
    fbApp = appMod.getApps().length ? appMod.getApp() : appMod.initializeApp(activeConfig);
    fbAuth = authMod.getAuth(fbApp);
    authMod.onAuthStateChanged(fbAuth, async (user) => {
      if (user) {
        try {
          currentIdToken = await user.getIdToken();
        } catch {
          currentIdToken = '';
        }
        currentUser = {
          uid: user.uid,
          email: user.email || '',
          displayName: user.displayName || '',
          photoURL: user.photoURL || '',
          emailVerified: Boolean(user.emailVerified),
          provider: user.providerData?.[0]?.providerId || 'password',
        };
        if (currentIdToken) await syncBackendSession(currentIdToken, apiBase);
      } else {
        currentIdToken = '';
        currentUser = null;
      }
      emit();
    });
  } catch (err) {
    console.warn('[Firebase Auth] Initialization skipped:', err);
    fbAuth = null;
  }
  return getAuthSnapshot();
}

export async function refreshIdToken() {
  if (!fbAuth?.currentUser) return '';
  try {
    currentIdToken = await fbAuth.currentUser.getIdToken(false);
    return currentIdToken;
  } catch {
    return currentIdToken;
  }
}

export function friendlyFirebaseError(err) {
  const code = String(err?.code || '');
  const map = {
    'auth/invalid-email': 'Enter a valid email address.',
    'auth/missing-password': 'Enter your password.',
    'auth/weak-password': 'Password must be at least 6 characters.',
    'auth/email-already-in-use': 'An account already exists with this email. Sign in instead.',
    'auth/invalid-credential': 'Incorrect email or password.',
    'auth/wrong-password': 'Incorrect email or password.',
    'auth/user-not-found': 'No account found with that email.',
    'auth/popup-closed-by-user': 'Google sign-in popup was closed.',
    'auth/unauthorized-domain': 'Add this domain to Firebase Console → Authentication → Settings → Authorized domains.',
    'auth/too-many-requests': 'Too many attempts. Wait a minute and try again.',
  };
  return map[code] || err?.message || 'Authentication failed.';
}

export async function firebaseSignInWithGoogle() {
  if (!fbAuth || !fbSdk) throw new Error('Firebase Auth is not configured yet.');
  const provider = new fbSdk.GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  const cred = await fbSdk.signInWithPopup(fbAuth, provider);
  currentIdToken = await cred.user.getIdToken(true);
  await syncBackendSession(currentIdToken);
  return cred.user;
}

export async function firebaseSignInEmail(email, password) {
  if (!fbAuth || !fbSdk) throw new Error('Firebase Auth is not configured yet.');
  const cred = await fbSdk.signInWithEmailAndPassword(fbAuth, email.trim(), password);
  currentIdToken = await cred.user.getIdToken(true);
  await syncBackendSession(currentIdToken);
  return cred.user;
}

export async function firebaseSignUpEmail(email, password, displayName = '') {
  if (!fbAuth || !fbSdk) throw new Error('Firebase Auth is not configured yet.');
  const cred = await fbSdk.createUserWithEmailAndPassword(fbAuth, email.trim(), password);
  if (displayName.trim()) {
    try { await fbSdk.updateProfile(cred.user, { displayName: displayName.trim() }); } catch {}
  }
  try { await fbSdk.sendEmailVerification(cred.user); } catch {}
  currentIdToken = await cred.user.getIdToken(true);
  await syncBackendSession(currentIdToken);
  return cred.user;
}

export async function firebaseResetPassword(email) {
  if (!fbAuth || !fbSdk) throw new Error('Firebase Auth is not configured yet.');
  await fbSdk.sendPasswordResetEmail(fbAuth, email.trim());
}

export async function firebaseSignOut(apiBase = '') {
  if (fbAuth && fbSdk) {
    try { await fbSdk.signOut(fbAuth); } catch {}
  }
  currentIdToken = '';
  currentUser = null;
  try {
    await fetch(`${apiBase}/api/auth/logout`, { method: 'POST', credentials: 'include' });
  } catch {}
  emit();
}

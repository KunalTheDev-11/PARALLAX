/**
 * Firebase Web App Configuration for Parallax Labs.
 *
 * At runtime, `firebaseAuth.js` fetches `/api/auth/firebase-config` first (populated from
 * Cloudflare Pages / FastAPI env vars). For pure static hosting without env vars configured yet,
 * paste your public Firebase Web SDK config here (Web API keys are public client identifiers —
 * NEVER put service account private keys or Paddle API keys in this file!).
 */
export const STATIC_FIREBASE_CONFIG = {
  apiKey: '',
  authDomain: '',
  projectId: '',
  storageBucket: '',
  messagingSenderId: '',
  appId: '',
};

export function hasFirebaseConfig(cfg) {
  return Boolean(cfg && cfg.apiKey && cfg.projectId && cfg.appId);
}

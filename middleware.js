import { next } from '@vercel/functions';

export default async function middleware(request) {
  const password = process.env.FOCUS_ADMIN_PASSWORD;
  const headers = {'Cache-Control':'private, no-store','Vary':'Authorization'};
  if (!password || password.length < 16) {
    return new Response('Private site. Owner setup required.', {status:503, headers});
  }
  const bytes = new TextEncoder();
  const digest = value => crypto.subtle.digest('SHA-256', bytes.encode(value));
  const auth = request.headers.get('authorization') || '';
  const expected = 'Basic ' + btoa(String.fromCharCode(...bytes.encode('admin:' + password)));
  const [actual, target] = await Promise.all([digest(auth), digest(expected)]);
  const a = new Uint8Array(actual), b = new Uint8Array(target);
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a[i] ^ b[i];
  if (mismatch) return new Response('Sign in to access Focus-Booster.', {
    status:401, headers:{...headers,'WWW-Authenticate':'Basic realm="Focus-Booster", charset="UTF-8"'}
  });
  return next({headers});
}

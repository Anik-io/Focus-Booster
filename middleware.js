import { next } from '@vercel/functions';
export default async function middleware(request) {
  if (new URL(request.url).pathname !== '/owner-login') return next();
  const reply = (status, code) => Response.json({code}, {status,headers:{'Cache-Control':'private, no-store'}});
  if (request.method !== 'POST') return reply(405,'method');
  if (request.headers.get('origin') !== new URL(request.url).origin) return reply(403,'origin');
  const password = process.env.FOCUS_ADMIN_PASSWORD;
  if (!password || password.length < 16) return reply(503,'setup');
  const digest = value => crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
  const expected = 'Bearer '+btoa(String.fromCharCode(...new TextEncoder().encode(password)));
  const [actual,target] = await Promise.all([digest(request.headers.get('authorization')||''), digest(expected)]);
  const a=new Uint8Array(actual), b=new Uint8Array(target);
  let diff=0;
  for(let i=0;i<a.length;i++) diff |= a[i]^b[i];
  return diff ? reply(401,'invalid') : reply(200,'unlocked');
}

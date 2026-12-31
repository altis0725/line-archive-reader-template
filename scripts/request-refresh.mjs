// Runs in GitHub Actions. Sends one refresh request; never retries; prints fixed codes only.
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
const AUDIENCE = 'line-refresh-sender-v1';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const fail = code => { throw new Error(code); };
async function json(path, missing) { try { return JSON.parse(await readFile(path, 'utf8')); } catch { return fail(missing); } }

export async function requestRefresh(env, { root = '.', fetcher = fetch } = {}) {
  const id = String(env.LINE_REFRESH_REQUEST_ID ?? '').toLowerCase();
  if (!UUID.test(id)) fail('invalid_request_id');
  const { url } = await json(`${root}/.line-refresh/sender.json`, 'sender_not_configured');
  if (!/^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)*\.workers\.dev\/refresh$/.test(url ?? '')) fail('sender_not_configured');
  // Written by the iPhone app when its owner turns the switch on.
  const device = await json(`${root}/.line-refresh/device.json`, 'phone_not_registered');
  if (device.schema !== 1 || device.environment !== 'production' || !/^[a-f0-9]{64,512}$/.test(device.device_token ?? '') || !/^[a-f0-9]{24}$/.test(device.archive_key_id ?? '')) fail('phone_not_registered');
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) fail('identity_unavailable');
  let token;
  try {
    const r = await fetcher(`${env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${AUDIENCE}`, { headers: { Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` }, redirect: 'error', signal: AbortSignal.timeout(10000) });
    token = r.status === 200 ? (await r.json()).value : null;
  } catch { token = null; }
  if (!token) fail('identity_unavailable');
  let r;
  try {
    r = await fetcher(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(25000),
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ schema: 1, request_id: id, device_token: device.device_token, archive_key_id: device.archive_key_id }) });
  } catch { fail('sender_result_uncertain'); }
  if (r.status !== 200) {
    let code; try { code = (await r.json()).error; } catch { /* fixed code below */ }
    fail(/^[a-z_0-9]{1,40}$/.test(code ?? '') ? code : 'sender_refused');
  }
  return { request_id: id, apple_accepted: true, delivery_verified: false };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (!process.argv.includes('--send')) console.log(JSON.stringify({ sent: false, reason: 'explicit_send_required' }));
  else try { console.log(JSON.stringify(await requestRefresh(process.env))); }
  catch (e) { console.error(JSON.stringify({ delivery_verified: false, error: /^[a-z_0-9]{1,40}$/.test(e.message) ? e.message : 'refresh_failed' })); process.exitCode = 1; }
}

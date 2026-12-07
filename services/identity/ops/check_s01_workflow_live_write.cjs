/**
 * File: services/identity/ops/check_s01_workflow_live_write.cjs
 * Purpose: One attended S01 synthetic curriculum workflow on truexdevelopment.
 * Related: school_admin_dev_bff_install.py and the signed synthetic pilot.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { chromium } = require('/home/trusthansen/s03-pr389-admin-oidc-20261204/node_modules/playwright');

const HOME = '/home/trusthansen';
const BFF_HOST = 'school-admin-dev.localhost';
const ORIGIN = 'https://' + BFF_HOST + ':18444';
const PROVIDER = 'https://truexdevelopment.tail52e570.ts.net';
const REALM = '/realms/omnilyzer-school-admin-dev';
const CERT = '/opt/sumlaude-school-admin-dev/qa-ca.crt';
const CERTUTIL = HOME + '/.local/share/m01-bff-nss-1bkQoEAR/usr/bin/certutil';
const INPUT = HOME + '/.local/share/m01-pilot-signed-6e063ed/credentials.json';
const ROLES = ['author', 'reviewer', 'unbound'];
const SCOPE = {
  organizationId: 'a3000000-0000-4000-8000-000000000001',
  programId: 'c3000000-0000-4000-8000-000000000001',
};

// Section: Read local synthetic input without displaying any credential.
function accounts() {
  const dir = fs.lstatSync(path.dirname(INPUT));
  assert(dir.isDirectory() && dir.uid === 1000 && (dir.mode & 0o777) === 0o700);
  const fd = fs.openSync(INPUT, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const file = fs.fstatSync(fd);
    assert(file.isFile() && file.uid === 1000 && (file.mode & 0o777) === 0o600 && file.size <= 8192);
    const { accounts: roles } = JSON.parse(fs.readFileSync(fd, 'utf8'));
    assert.deepEqual(Object.keys(roles).sort(), [...ROLES].sort());
    for (const role of ROLES) {
      assert(typeof roles[role].password === 'string' && roles[role].password.length >= 24);
    }
    return roles;
  } finally {
    fs.closeSync(fd);
  }
}

// Section: Use only an ephemeral browser trust store for the private CA.
async function launch(home) {
  const info = fs.lstatSync(CERT);
  assert(info.isFile() && info.uid === 0 && (info.mode & 0o777) === 0o444);
  const nss = path.join(home, '.pki/nssdb');
  fs.mkdirSync(nss, { mode: 0o700, recursive: true });
  const isolatedEnv = {
    HOME: home,
    PATH: '/usr/bin:/bin',
    LC_ALL: 'C',
    PLAYWRIGHT_BROWSERS_PATH: HOME + '/.cache/ms-playwright',
  };
  const certutil = (...args) =>
    execFileSync(CERTUTIL, ['-d', 'sql:' + nss, ...args], { env: isolatedEnv, stdio: 'pipe' });
  certutil('-N', '--empty-password');
  certutil('-A', '-n', 'M01 private DEV QA', '-t', 'C,,', '-i', CERT);
  process.env.PLAYWRIGHT_BROWSERS_PATH = isolatedEnv.PLAYWRIGHT_BROWSERS_PATH;
  return chromium.launch({
    headless: true,
    executablePath: isolatedEnv.PLAYWRIGHT_BROWSERS_PATH + '/chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell',
    env: isolatedEnv,
    args: ['--no-proxy-server', '--host-resolver-rules=MAP ' + BFF_HOST + ' 127.0.0.1'],
  });
}

// Section: Send same-origin authenticated API requests using the real browser.
async function request(page, url, body, csrf) {
  return page.evaluate(async ({ url, body, csrf }) => {
    const options = { credentials: 'same-origin', redirect: 'error' };
    if (body !== undefined) {
      options.method = 'POST';
      options.headers = { 'Content-Type': 'application/json' };
      if (csrf) options.headers['X-CSRFToken'] = csrf;
      options.body = JSON.stringify(body);
    }
    const response = await fetch(url, options);
    const type = response.headers.get('content-type') || '';
    return { status: response.status, body: type.includes('application/json') ? await response.json() : null };
  }, { url, body, csrf });
}

// Read the current CSRF token after login or identity rotation.
async function csrfToken(page) {
  const result = await request(page, '/auth/csrf');
  assert(result.status === 200 && typeof result.body?.csrf_token === 'string');
  return result.body.csrf_token;
}

// Revoke the current capability and provider token before closing the context.
async function logout(page) {
  const token = await csrfToken(page);
  const response = await request(page, '/auth/logout', {}, token);
  assert(response.status === 200 && response.body?.authenticated === false &&
         response.body?.providerTokenRevoked === true);
  assert((await request(page, '/auth/session')).body?.authenticated === false);
}

const { createHash } = require('node:crypto');
const readline = require('node:readline/promises');
const ENDPOINT = '/api/valoria/school-admin/organizations/' + SCOPE.organizationId
  + '/programs/' + SCOPE.programId + '/curriculum';
const EDITION = '03000000-0000-4000-8000-000000000002';
const ENROLMENT = 'e3000000-0000-4000-8000-000000000001';
const REASON = 'QA ONLY: move the first fixture lesson to position 2.';
const EVIDENCE = 'QA ONLY: independent synthetic workflow review.';
const VHOST = '/etc/nginx/sites-enabled/zz-m01-school-admin-bff.conf';
const VHOST_SHA = '907f02e2c7c107d217904dbbe514fcde319849f4463be618a39cf387f89a9b6d';
const DOCKER_ARGS = ['--host=unix:///var/run/docker.sock','exec','-i','-u','postgres',
  '067d6e174ee92d21c90bc9f42057002c8505cddd278d7a9a552ba6ea2eba051d',
  'psql','-X','-w','-qAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','sumlaude_learning'];
const JOURNAL = path.join(HOME, '.local/share/s01-workflow-live-write-20261207');
const MARKER = path.join(JOURNAL, 's01-workflow-write-attempt.json');
const ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const V4 = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const SNAPSHOT_SQL = "BEGIN READ ONLY;\nSELECT json_build_object(\n  'environment', (SELECT count(*)=1 AND bool_and(\n    environment='DEV' AND encode(sha256(convert_to(to_jsonb(e)::text,'UTF8')),'hex')=\n      '87409ce30b7261212431764ce3eb7ab03815cfe9f608b777b593cfb51f7a81cd')\n    FROM sumlaude_admin.s03_environment_identity e),\n  'admissions', (SELECT count(*) FROM sumlaude_private.school_admin_identity_links\n    WHERE (id,actor) IN (('63000000-0000-4000-8000-000000000001',93001),\n                         ('63000000-0000-4000-8000-000000000002',93002))\n      AND issuer='https://truexdevelopment.tail52e570.ts.net/realms/omnilyzer-school-admin-dev'\n      AND adult_status='declared_adult' AND revoked_at IS NULL\n      AND expires_at>clock_timestamp()+interval '15 minutes'),\n  'edition', (SELECT count(*) FROM public.sumlaude_curriculum_editions\n    WHERE id='03000000-0000-4000-8000-000000000002' AND edition_key='qa-v1' AND status='published'),\n  'learner', (SELECT count(*) FROM public.valoria_program_enrollments\n    WHERE id='e3000000-0000-4000-8000-000000000001' AND user_id=93003\n      AND organization_id='a3000000-0000-4000-8000-000000000001'\n      AND program_id='c3000000-0000-4000-8000-000000000001' AND status='active'),\n  'adoptions', (SELECT coalesce(json_agg(json_build_object(\n    'id',id,'overlay',overlay_id,'status',status,'previous',supersedes_id,'operation',request_id)\n    ORDER BY id),'[]'::json) FROM public.sumlaude_program_curriculum_adoptions\n    WHERE organization_id='a3000000-0000-4000-8000-000000000001'\n      AND program_id='c3000000-0000-4000-8000-000000000001' AND edition_id='03000000-0000-4000-8000-000000000002'),\n  'overlays', (SELECT coalesce(json_agg(json_build_object(\n    'id',id,'status',status,'author',created_by,'reviewer',reviewed_by,'sha',source_sha256)\n    ORDER BY id),'[]'::json) FROM public.sumlaude_school_curriculum_overlays\n    WHERE organization_id='a3000000-0000-4000-8000-000000000001'\n      AND program_id='c3000000-0000-4000-8000-000000000001' AND edition_id='03000000-0000-4000-8000-000000000002'),\n  'changes', (SELECT coalesce(json_agg(json_build_object(\n    'overlay',overlay_id,'course',course_key,'occurrence',occurrence_key,'action',action,'segment',segment_key,\n    'position',position,'reason',explanation) ORDER BY overlay_id),'[]'::json)\n    FROM public.sumlaude_school_curriculum_changes),\n  'receipts', (SELECT coalesce(json_agg(json_build_object('nonce',nonce,'overlay',overlay_id)\n    ORDER BY nonce),'[]'::json) FROM public.sumlaude_curriculum_create_receipts),\n  'pins', (SELECT coalesce(json_agg(json_build_object('enrolment',program_enrollment_id,'adoption',adoption_id)\n    ORDER BY program_enrollment_id),'[]'::json) FROM public.sumlaude_enrollment_curriculum_pins),\n  'events', (SELECT coalesce(json_agg(json_build_object('enrolment',program_enrollment_id,'actor',changed_by,\n    'before',from_adoption_id,'after',to_adoption_id,'operation',operation_id) ORDER BY id),'[]'::json)\n    FROM public.sumlaude_enrollment_curriculum_pin_events),\n  'admin_sessions', (SELECT count(*) FROM sumlaude_private.school_admin_sessions\n    WHERE revoked_at IS NULL AND expires_at>clock_timestamp()),\n  'learner_sessions', (SELECT count(*) FROM sumlaude_private.learner_sessions)\n);\nROLLBACK;" + '\n';
const ASSETS = {
  '/school-admin/': '70579b6558862b7ad1838f3346b5e07ff3ab8c71deccebeb93c70f5d7d74e12f',
  '/school-admin/assets/index-BEnPiUi9.js': '1147fdb79c642386f73779315574b0200d103a1625786a6c34c235037a2ec649',
  '/school-admin/assets/index-DlD-yeky.css': 'b4e09d53917792c6c57c35414b0606108becddeee636865c162260e6ef6c2a78',
};
const READ_ROUTES = new Set(['/school-admin/', '/school-admin/assets/index-BEnPiUi9.js',
  '/school-admin/assets/index-DlD-yeky.css', '/auth/login', '/auth/callback', '/auth/session', '/auth/csrf']);

// Section: Inspect the exact DEV state using a read-only, fixed-target transaction.
function snapshot() {
  const state = JSON.parse(execFileSync('/usr/bin/docker', DOCKER_ARGS, {
    input: SNAPSHOT_SQL, encoding: 'utf8', timeout: 10000, stdio: ['pipe','pipe','pipe'],
  }));
  assert.equal(state.environment, true);
  assert.equal(state.admissions, 2);
  assert.equal(state.edition, 1);
  assert.equal(state.learner, 1);
  assert.equal(state.learner_sessions, 0);
  return state;
}

// Reject existing writes, active test sessions or an unexpected virtual host before approval.
function ready(adminSessions=0) {
  assert.equal(createHash('sha256').update(fs.readFileSync(VHOST)).digest('hex'), VHOST_SHA);
  for (const [route, sha] of Object.entries(ASSETS)) {
    const bytes = execFileSync('/usr/bin/curl', ['-q','--fail','--silent','--noproxy','*',
      '--resolve',BFF_HOST+':18444:127.0.0.1','--cacert',CERT,'--max-time','5',ORIGIN+route],
      { timeout: 7000, stdio: ['ignore','pipe','pipe'] });
    assert.equal(createHash('sha256').update(bytes).digest('hex'), sha);
  }
  const state = snapshot();
  assert.equal(state.admin_sessions, adminSessions);
  assert.equal(state.adoptions.length, 1);
  const baseline = state.adoptions[0];
  assert(ID.test(baseline.id) && baseline.status === 'active' && baseline.overlay === null
    && baseline.previous === null && baseline.operation === '03333333-3333-4333-8333-333333333334');
  for (const key of ['overlays','changes','receipts','pins','events']) assert.deepEqual(state[key], []);
  return baseline.id;
}

// Record one durable attempt immediately before the first browser action that writes curriculum state.
function reserveAttempt() {
  const local = fs.lstatSync(JOURNAL);
  assert(local.isDirectory() && local.uid === 1000 && (local.mode & 0o777) === 0o700);
  const fd = fs.openSync(MARKER,'wx',0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify({ build: '0a65f0d', startedAt: new Date().toISOString() }) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  const dir = fs.openSync(JOURNAL, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
  try {
    fs.fsyncSync(dir);
  } finally {
    fs.closeSync(dir);
  }
}

// Section: Permit exactly one browser request matching the currently approved step.
function matches(payload, expected, idRequired) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  const { operationId, ...fields } = payload;
  if (idRequired ? typeof operationId !== 'string' || !V4.test(operationId) : 'operationId' in payload) {
    return false;
  }
  try {
    assert.deepEqual(fields, expected);
    return true;
  } catch {
    return false;
  }
}

// Forward credentials once. Accept only a redirect that the browser follows as a GET.
async function submitLogin(route, actor) {
  let upstream;
  try {
    upstream = await route.fetch({ maxRedirects: 0, maxRetries: 0, timeout: 12000 });
    assert([302, 303].includes(upstream.status()));
    const location = new URL(upstream.headers().location, PROVIDER);
    assert(location.origin === ORIGIN && location.pathname === '/auth/callback'
      && !location.username && !location.password && !location.hash
      && location.searchParams.has('state') && location.searchParams.has('code'));
  } catch {
    actor.blocked = true;
    if (upstream) await upstream.dispose();
    return route.abort();
  }
  try {
    return await route.fulfill({ response:upstream });
  } finally {
    await upstream.dispose();
  }
}

// Fail closed for unexpected application requests; never log URL parameters, bodies or credentials.
async function guardRoute(route, actor) {
  const req = route.request();
  const dest = new URL(req.url());
  const method = req.method();
  if (dest.origin === PROVIDER && method === 'GET' &&
      (dest.pathname.startsWith(REALM + '/') || dest.pathname.startsWith('/resources/'))) {
    return route.continue();
  }
  if (dest.origin === PROVIDER && method === 'POST' && dest.href === actor.formAction && !actor.formSubmitted) {
    actor.formSubmitted = true;
    return submitLogin(route, actor);
  }
  if (dest.origin === ORIGIN) {
    if (method === 'GET' && READ_ROUTES.has(dest.pathname)) return route.continue();
    if (method === 'POST' && !dest.search && !dest.hash) {
      try {
        const body = req.postDataJSON();
        if (dest.pathname === '/auth/logout' && matches(body, {}, false)) return route.continue();
        if (dest.pathname === '/auth/school-admin' && matches(body, SCOPE, false)) return route.continue();
        if (dest.pathname === ENDPOINT) {
          if (matches(body, { action:'status' }, false)) return route.continue();
          const step = actor.step;
          const writer = body?.action === 'publish' ? 'reviewer' : 'author';
          if (actor.role === writer && step && !step.used && matches(body, step.expected, step.idRequired)) {
            step.used = true;
            step.operation = body.operationId;
            return route.continue();
          }
        }
      } catch {
        actor.blocked = true;
      }
    }
  }
  // Browsers may request a favicon that this private vhost intentionally lacks.
  if (dest.pathname !== '/favicon.ico') actor.blocked = true;
  return route.abort();
}

// Open a clean browser context and prove the exact Keycloak form action before filling credentials.
async function openProfile(browser, role, password, actors) {
  const context = await browser.newContext({ serviceWorkers: 'block',
    viewport: { width: role === 'author' ? 390 : 1280, height: 820 } });
  const actor = { role, context, step: null, blocked: false, signedIn: false };
  actors.push(actor);
  await context.route('**/*', route => guardRoute(route, actor));
  const page = actor.page = await context.newPage();
  page.setDefaultTimeout(12000);
  await page.goto(ORIGIN + '/school-admin/');
  const signIn = page.getByRole('link', { name:'Sign in', exact:true });
  assert.equal(await signIn.getAttribute('href'), '/auth/login');
  await Promise.all([
    page.waitForURL(target => target.origin === PROVIDER &&
      target.pathname === REALM + '/protocol/openid-connect/auth'),
    signIn.click(),
  ]);
  const form = page.locator('#kc-form-login');
  const action = new URL(await form.getAttribute('action'), page.url());
  assert.equal(action.origin, PROVIDER);
  assert.equal(action.pathname, REALM + '/login-actions/authenticate');
  assert.deepEqual(action.searchParams.getAll('client_id'), ['sumlaude-school-admin-dev']);
  assert(!action.hash && !action.username && !action.password);
  actor.formAction = action.href;
  await form.locator('#username').fill('m01-school-admin-' + role + '-20261204');
  await form.locator('#password').fill(password);
  // The callback may set the cookie before the landing navigation completes.
  actor.signedIn = true;
  await Promise.all([page.waitForURL(ORIGIN + '/school-admin/'),form.locator('#kc-login').click()]);
  if (role === 'unbound') {
    await page.getByRole('alert').filter({hasText:'This account does not have access'}).waitFor();
    assert.equal(await page.getByRole('button',{name:'Save draft'}).count(),0);
  } else {
    await page.getByText('qa-v1',{exact:true}).waitFor();
    await page.getByRole('heading',{name:'Create school draft'}).waitFor();
  }
  assert(!actor.blocked);
  return actor;
}

// Close the granted session through the actual UI, with the API logout reserved for failure cleanup.
async function signOut(actor) {
  await actor.page.getByRole('button',{name:'Sign out',exact:true}).click();
  await actor.page.getByRole('status').filter({hasText:'You have signed out.'}).waitFor();
  assert(!actor.blocked);
  actor.signedIn = false;
}

// Wait for the one permitted network response and the UI's corresponding success message.
async function clickWrite(actor, button, expected, idRequired, message, outcome) {
  assert(!actor.blocked && !actor.step);
  const step = actor.step = { expected, idRequired, used: false };
  try {
    const [response] = await Promise.all([
      actor.page.waitForResponse(res => {
        const req = res.request();
        return res.url() === ORIGIN + ENDPOINT && req.method() === 'POST'
          && matches(req.postDataJSON(), expected, idRequired);
      }),
      actor.page.getByRole('button',{ name:button, exact:true }).click(),
    ]);
    assert(step.used && response.status() === 200 && !actor.blocked);
    const body = await response.json();
    const id = outcome === 'explicitly_upgraded' ? body.adoptionId : body.id;
    assert(ID.test(id) && body.status === outcome);
    await actor.page.getByRole('status').filter({hasText:message}).waitFor();
    return { id, operation:step.operation };
  } finally {
    actor.step = null;
  }
}

// Create only the exact seeded Maths reorder and verify its receipt and persisted fields.
async function createDraft(author) {
  await author.page.getByLabel('Reason for the change').fill(REASON);
  const result = await clickWrite(author, 'Save draft', {
    action:'create', editionId:EDITION,
    changes:[{ courseKey:'math', occurrenceKey:'first', action:'reorder',
                segmentKey:'qa-one', position:2, explanation:REASON }],
  }, true, 'School draft saved.', 'draft');
  const state = snapshot();
  assert.deepEqual(state.overlays,[{id:result.id,status:'draft',author:93001,reviewer:null,sha:null}]);
  assert.deepEqual(state.changes,[{overlay:result.id,course:'math',occurrence:'first',action:'reorder',
    segment:'qa-one',position:2,reason:REASON}]);
  assert.deepEqual(state.receipts,[{nonce:result.operation.replaceAll('-',''),overlay:result.id}]);
  assert.equal(state.adoptions.length,1);
  assert.deepEqual(state.pins,[]);
  assert.deepEqual(state.events,[]);
  return result.id;
}

// Publish by the separate reviewer using the digest returned by the existing status action.
async function publishDraft(reviewer, overlay) {
  await reviewer.page.getByRole('button',{name:'Refresh status',exact:true}).click();
  await reviewer.page.getByText(REASON,{exact:true}).waitFor();
  const status = await request(reviewer.page, ENDPOINT, {action:'status'}, await csrfToken(reviewer.page));
  assert.equal(status.status,200);
  assert.equal(status.body.overlays.length,1);
  const record = status.body.overlays[0];
  assert(record.id === overlay && record.editionId === EDITION && record.version === 1
    && record.status === 'draft' && /^[a-f0-9]{64}$/.test(record.candidateSha256));
  await reviewer.page.getByLabel('Review evidence for revision 1').fill(EVIDENCE);
  const published = await clickWrite(reviewer,'Publish revision 1',
    {action:'publish',overlayId:overlay,sourceSha256:record.candidateSha256,evidenceRef:EVIDENCE},
    false,'Revision published.','published');
  assert.equal(published.id,overlay);
  const state = snapshot();
  assert.deepEqual(state.overlays,[{id:overlay,status:'published',author:93001,reviewer:93002,sha:record.candidateSha256}]);
  assert.equal(state.adoptions.length,1);
  assert.deepEqual(state.pins,[]);
  assert.deepEqual(state.events,[]);
}

// Adopt the verified revision and check that the existing enrolment stays pinned to its prior adoption.
async function adoptDraft(author, overlay, baseline) {
  await author.page.getByRole('button',{name:'Refresh status',exact:true}).click();
  await author.page.getByLabel('Make revision 1 active for this programme').check();
  const result = await clickWrite(author,'Adopt revision 1',
    {action:'adopt',editionId:EDITION,overlayId:overlay},true,'Revision is active for this programme.','active');
  const state = snapshot();
  assert.equal(state.adoptions.length,2);
  assert(state.adoptions.some(row => row.id === baseline && row.status === 'ended' && row.overlay === null));
  assert.deepEqual(state.adoptions.find(row => row.id === result.id),
    {id:result.id,overlay,status:'active',previous:baseline,operation:result.operation});
  assert.deepEqual(state.pins,[{enrolment:ENROLMENT,adoption:baseline}]);
  assert.deepEqual(state.events,[]);
  return result.id;
}

// Upgrade only the exact test enrolment and prove the single append-only transition.
async function upgradeEnrolment(author, baseline, adopted) {
  await author.page.getByLabel('Move the test enrolment to the revision active when the request runs').check();
  const result = await clickWrite(author,'Upgrade test enrolment',{action:'upgrade',enrollmentId:ENROLMENT},
    true,'Test enrolment upgraded.','explicitly_upgraded');
  assert.equal(result.id,adopted);
  const state = snapshot();
  assert.deepEqual(state.pins,[{enrolment:ENROLMENT,adoption:adopted}]);
  assert.deepEqual(state.events,[{enrolment:ENROLMENT,actor:93001,before:baseline,after:adopted,
    operation:result.operation}]);
  assert.equal(state.overlays.length,1);
  assert.equal(state.adoptions.length,2);
  assert.equal(state.changes.length,1);
  assert.equal(state.receipts.length,1);
}

// Main flow: preflight can run without a terminal; one live write run requires its own owner approval.
async function main() {
  let phase='operator';
  let home, browser;
  let failed=false;
  const actors=[];
  try {
    const args=process.argv.slice(2);
    const preflight=args.length===1 && args[0]==='--preflight';
    assert(process.getuid()===1000 && os.hostname()==='truexdevelopment');
    assert(preflight || (args.length===0 && process.stdin.isTTY && process.stdout.isTTY));
    assert(!fs.existsSync(MARKER));
    phase='preflight';
    let baseline=ready();
    console.log('S01_WORKFLOW_WRITE_PREFLIGHT_PASS');
    if (preflight) return 0;
    phase='approval';
    console.log('Privat DEV, QA ONLY school A / program A og qa-v1.');
    console.log('Testen gemmer én revision, publicerer den med separat reviewer, tager den i brug og opgraderer én testtilmelding.');
    console.log('Godkend kun i et eksklusivt S03-vindue. Revisionen og testhistorikken bevares.');
    const input=readline.createInterface({input:process.stdin,output:process.stdout});
    try {
      assert((await input.question('Skriv GODKEND: ')).trim()==='GODKEND');
    } finally {
      input.close();
    }
    phase='fresh-preflight';
    assert(!fs.existsSync(MARKER) && baseline===ready());
    phase='profiles';
    const roles=accounts();
    home=fs.mkdtempSync('/tmp/s01-workflow-write-');
    browser=await launch(home);
    const unbound=await openProfile(browser,'unbound',roles.unbound.password,actors);
    await signOut(unbound);
    const author=await openProfile(browser,'author',roles.author.password,actors);
    const reviewer=await openProfile(browser,'reviewer',roles.reviewer.password,actors);
    assert(!author.blocked && !reviewer.blocked);
    phase='pre-write-readback';
    assert.equal(ready(2), baseline);
    phase='consume';
    reserveAttempt();
    phase='create';
    const overlay=await createDraft(author);
    console.log('S01_WORKFLOW_LIVE_CREATE_PASS');
    phase='publish';
    await publishDraft(reviewer,overlay);
    console.log('S01_WORKFLOW_LIVE_INDEPENDENT_PUBLISH_PASS');
    phase='adopt';
    const adopted=await adoptDraft(author,overlay,baseline);
    console.log('S01_WORKFLOW_LIVE_ADOPT_OLD_PIN_PASS');
    phase='upgrade';
    await upgradeEnrolment(author,baseline,adopted);
    console.log('S01_WORKFLOW_LIVE_UPGRADE_HISTORY_PASS');
    phase='logout';
    await signOut(author);
    await signOut(reviewer);
    assert.equal(snapshot().admin_sessions,0);
  } catch {
    failed=true;
    console.error('S01_WORKFLOW_LIVE_WRITE_HOLD stage=' + phase);
  } finally {
    for (const actor of actors) {
      if (!actor.signedIn) continue;
      try {
        actor.step = null;
        await actor.page.goto(ORIGIN+'/auth/session');
        const session = await request(actor.page,'/auth/session');
        assert(session.status === 200 && typeof session.body?.authenticated === 'boolean');
        if (session.body.authenticated) {
          await logout(actor.page);
        } else if (actor.formSubmitted) {
          failed=true;
          console.error('S01_WORKFLOW_LIVE_PROVIDER_LOGOUT_UNVERIFIED role='+actor.role);
        }
      } catch {
        failed=true;
        console.error('S01_WORKFLOW_LIVE_LOGOUT_UNVERIFIED role='+actor.role);
      }
    }
    if (actors.length) {
      try { assert.equal(snapshot().admin_sessions,0); }
      catch { failed=true; console.error('S01_WORKFLOW_LIVE_SESSION_READBACK_HOLD'); }
    }
    try { if (browser) await browser.close(); }
    catch { failed=true; console.error('S01_WORKFLOW_LIVE_BROWSER_CLEANUP_HOLD'); }
    finally {
      try { if (home) fs.rmSync(home,{ recursive:true, force:true }); }
      catch { failed=true; console.error('S01_WORKFLOW_LIVE_PROFILE_CLEANUP_HOLD'); }
    }
  }
  if (failed) return 1;
  console.log('S01_WORKFLOW_LIVE_WRITE_PASS changes=1 published=1 adopted=1 upgraded=1');
  return 0;
}

if (require.main === module) {
  main().then(code => { process.exitCode=code; }).catch(() => {
    console.error('S01_WORKFLOW_LIVE_WRITE_HOLD stage=cleanup');
    process.exitCode=1;
  });
}

module.exports={matches};

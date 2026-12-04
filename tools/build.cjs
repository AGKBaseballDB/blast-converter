#!/usr/bin/env node
// パスワード付きページの作成・取り出し（PBKDF2-SHA256 60万回 → AES-256-GCM、中身は gzip した HTML）
//
//   node tools/build.cjs build   <元のHTML> '<パスワード>' [--new]
//        → index.html を作り直す。すでに index.html があれば、同じ salt・kid を使う
//          （端末に保存した「30日間ログイン」がそのまま使える）。パスワードが合わないと止まる。
//          パスワードを変えるときだけ --new を付ける（全員もう一度ログインが必要になる）。
//   node tools/build.cjs decrypt '<パスワード>' <出力先.html>
//        → 公開中の index.html から元のHTMLを取り出す（アプリを直すときはここから始める）
//
// 元のHTML・パスワードはリポジトリに入れない（.gitignore の src/ に置くか、リポジトリの外に置く）。
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { webcrypto } = require('crypto');
const core = require('./gate-core.js');

const ITER = 600000;
const ROOT = path.join(__dirname, '..');
const PAGE = path.join(ROOT, 'index.html');

function readPayload(file) {
  const page = fs.readFileSync(file, 'utf8');
  const m = page.match(/<script type="application\/octet-stream" id="payload" data-salt="([^"]+)" data-iv="([^"]+)" data-iter="(\d+)" data-kid="([^"]+)">([^<]+)<\/script>/);
  if (!m) throw new Error('index.html に暗号化データが見つかりません');
  return { salt: m[1], iv: m[2], iter: +m[3], kid: m[4], data: m[5] };
}

async function build(src, password, fresh) {
  let salt, kid, iter = ITER;
  if (fs.existsSync(PAGE) && !fresh) {
    const p = readPayload(PAGE);
    const raw = await core.gDeriveRaw(password, p.salt, p.iter);
    try { await core.gOpen(raw, p.iv, p.data); } catch (e) {
      throw new Error('パスワードが公開中のページと合いません（変えるときは --new を付ける）');
    }
    ({ salt, kid, iter } = p);
  } else {
    salt = core.gB64e(webcrypto.getRandomValues(new Uint8Array(16)));
    kid = Buffer.from(webcrypto.getRandomValues(new Uint8Array(6))).toString('hex');
  }
  const raw = await core.gDeriveRaw(password, salt, iter);
  const html = fs.readFileSync(src);
  const gz = zlib.gzipSync(html, { level: 9 });
  const key = await webcrypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, gz));
  const tpl = fs.readFileSync(path.join(__dirname, 'gate-template.html'), 'utf8');
  const coreSrc = fs.readFileSync(path.join(__dirname, 'gate-core.js'), 'utf8').replace(/^if \(typeof module.*$/m, '');
  const page = tpl
    .replace('__CORE__', () => coreSrc)
    .replace('__SALT__', salt)
    .replace('__IV__', core.gB64e(iv))
    .replace('__ITER__', String(iter))
    .replace('__KID__', kid)
    .replace('__DATA__', () => core.gB64e(ct));
  // 安全確認：平文が残っていないこと、同じパスワードで開けること
  for (const marker of ['Blast', 'Trackman', 'parseCSV']) {
    if (page.includes(marker)) throw new Error(`平文らしい文字（${marker}）が残っています。中止します`);
  }
  const back = await core.gOpen(raw, core.gB64e(iv), core.gB64e(ct));
  if (back !== html.toString('utf8')) throw new Error('作ったページを開き直せませんでした。中止します');
  fs.writeFileSync(PAGE, page);
  console.log(`index.html を作りました（元 ${html.length} B → ページ ${Buffer.byteLength(page)} B、kid ${kid}）`);
}

async function decrypt(password, out) {
  const p = readPayload(PAGE);
  const raw = await core.gDeriveRaw(password, p.salt, p.iter);
  let html;
  try { html = await core.gOpen(raw, p.iv, p.data); } catch (e) { throw new Error('パスワードが違います'); }
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  fs.writeFileSync(out, html);
  console.log(`${out} に取り出しました（${Buffer.byteLength(html)} B）`);
}

(async () => {
  const [cmd, ...a] = process.argv.slice(2);
  if (cmd === 'build' && a.length >= 2) await build(a[0], a[1], a.includes('--new'));
  else if (cmd === 'decrypt' && a.length === 2) await decrypt(a[0], a[1]);
  else { console.error(fs.readFileSync(__filename, 'utf8').split('\n').slice(1, 12).join('\n')); process.exit(2); }
})().catch(e => { console.error(e.message); process.exit(1); });

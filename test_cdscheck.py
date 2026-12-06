#!/usr/bin/env python3
"""cdscheck.py のテスト。ネットワークに出ません。

    python3 test_cdscheck.py

RFC 4034 5.4 / RFC 4509 2.3 の DS の例、RFC 8078 4 節と Errata 5049 の削除の形、
RFC 7344 Appendix B の Double-DS ロールオーバーの手順表を期待値にしています。
fixtures/ は 2026-12-06 に dns.google から取得した応答です。
"""
import io
import os

import cdscheck as m

HERE = os.path.dirname(os.path.abspath(__file__))
fails, count = [], 0


def check(name, got, want):
    global count
    count += 1
    if got == want:
        print('ok   %s' % name)
    else:
        print('FAIL %s\n       got  %r\n       want %r' % (name, got, want))
        fails.append(name)


def levels(r):
    return [lv for lv, _ in r['notes']]


def has(r, level, text):
    return any(lv == level and text in msg for lv, msg in r['notes'])


# --- RFC 4034 5.4 / RFC 4509 2.3: 同じ DNSKEY から SHA-1 と SHA-256 の DS --------------------
K = ('256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvx'
     'egXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==')
k = m.parse_dnskey(K)
check('RFC 4034 5.4: 鍵タグ', k['keytag'], 60485)
check('RFC 4034 5.4: SHA-1', m.ds_digest('dskey.example.com.', k, 1), '2bb183af5f22588179a53b0a98631fad1a292118')
check('RFC 4509 2.3: SHA-256', m.ds_digest('dskey.example.com', k, 2),
      'd4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a')
check('所有者名は大文字小文字を区別しない', m.ds_digest('DSKEY.Example.COM.', k, 2), m.ds_digest('dskey.example.com.', k, 2))
check('未対応のダイジェスト種別は None', m.ds_digest('dskey.example.com.', k, 3), None)
check('ルートのワイヤ形式', m.owner_wire('.'), b'\x00')

# --- 実データの鍵で、架空のゾーン example. の DS を作る ---------------------------------------
db = m.parse_fixture(os.path.join(HERE, 'fixtures', 'live-2026-12-06.txt'))
KA = db[('se.', 60)][2][0][3]            # 鍵 A（se の KSK を借りる）
KB = db[('uk.', 60)][2][0][3]            # 鍵 B（uk の KSK を借りる）
ZSK = db[('se.', 48)][2][1][3]
Z = 'example.'
A, B = m.parse_dnskey(KA), m.parse_dnskey(KB)


def ds(key, dtype=2):
    return '%d %d %d %s' % (key['keytag'], key['alg'], dtype, m.ds_digest(Z, key, dtype).upper())


check('鍵 A の鍵タグ（se の KSK）', A['keytag'], 59407)
check('鍵 B の鍵タグ（uk の KSK）', B['keytag'], 43876)
check('se の CDS は自分の KSK の SHA-256', m.ds_digest('se.', A, 2).upper(), db[('se.', 59)][2][0][3].split()[3])
check('所有者名が違えば同じ鍵でもダイジェストは別', m.ds_digest(Z, A, 2) == m.ds_digest('se.', A, 2), False)

# --- RFC 7344 Appendix B: Double-DS ロールオーバー --------------------------------------------
#  Step | 親の DS | 子の KSK | DNSKEY に署名 | 子の CDS
#  開始 |   A     |   A      |   A           |  -
#  1    |   A     |   A      |   A           |  AB
#  2    |   AB    |   A      |   A           |  AB
#  3    |   AB    |   B      |   B           |  AB
#  4    |   AB    |   B      |   B           |  B
#  5    |   B     |   B      |   B           |  B
#  6    |   B     |   B      |   B           |  -（任意で削除）
steps = [
    ('開始', [ds(A)], [KA, ZSK], [], [], [A['keytag']], 'none'),
    ('1 CDS を追加', [ds(A)], [KA, ZSK], [ds(A), ds(B)], [KA, KB], [A['keytag']], 'update-pending'),
    ('2 親が DS を更新', [ds(A), ds(B)], [KA, ZSK], [ds(A), ds(B)], [KA, KB], [A['keytag']], 'in-sync'),
    ('3 実際のロールオーバー', [ds(A), ds(B)], [KB, ZSK], [ds(A), ds(B)], [KA, KB], [B['keytag']], 'in-sync'),
    ('4 子の後片付け', [ds(A), ds(B)], [KB, ZSK], [ds(B)], [KB], [B['keytag']], 'update-pending'),
    ('5 親の後片付け', [ds(B)], [KB, ZSK], [ds(B)], [KB], [B['keytag']], 'in-sync'),
    ('6 CDS を削除（任意）', [ds(B)], [KB, ZSK], [], [], [B['keytag']], 'none'),
]
for name, d, dk, c, ck, sig, state in steps:
    r = m.analyze(Z, d, dk, c, ck, rrsig_keytags=sig)
    check('Appendix B %s: 状態' % name, r['state'], state)
    check('Appendix B %s: NG なし' % name, 'NG' in levels(r), False)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A), ds(B)], [KA, KB], rrsig_keytags=[A['keytag']])
check('Step 1: 追加は B、削除なし', has(r, 'NOTE', '追加 43876/8／削除 なし'), True)
check('Step 1: B は DNSKEY に無い＝事前公開の NOTE', has(r, 'NOTE', 'CDS 43876 は DNSKEY に無い鍵'), True)
check('Step 1: Continuity は A', r['continuity'], [A['keytag']])
r = m.analyze(Z, [ds(A), ds(B)], [KB, ZSK], [ds(B)], [KB], rrsig_keytags=[B['keytag']])
check('Step 4: 削除は A', has(r, 'NOTE', '追加 なし／削除 59407/8'), True)

# 手順を飛ばした場合: Step 1 の状態で CDS を B だけにする → DNSKEY に署名している A を指す DS が無くなる
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(B)], [KB], rrsig_keytags=[A['keytag']])
check('手順飛ばし: Continuity 違反は NG', has(r, 'NG', 'Continuity'), True)
check('手順飛ばし: Continuity の鍵は空', r['continuity'], [])
# Step 3 の前に A を DNSKEY から消してしまった場合（親の DS は A のみ）
r = m.analyze(Z, [ds(A)], [KB, ZSK], [ds(A), ds(B)], [KA, KB], rrsig_keytags=[B['keytag']])
check('A を先に消した: 今の DS には検証の経路が無い', has(r, 'NG', '検証の経路が無い'), True)
check('A を先に消した: CDS の通りなら B で経路はできる', r['continuity'], [B['keytag']])

# --- CDS と CDNSKEY の整合（RFC 7344 4 / RFC 9975 3.1） --------------------------------------
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A), ds(B)], [KA], rrsig_keytags=[A['keytag']])
check('CDS にだけある鍵は NG', has(r, 'NG', 'CDS 43876/8/2 が指す鍵が CDNSKEY に無い'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A)], [KA, KB], rrsig_keytags=[A['keytag']])
check('CDNSKEY にだけある鍵は NG', has(r, 'NG', 'CDNSKEY 43876'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A, 4)], [KA], rrsig_keytags=[A['keytag']])
check('SHA-384 の CDS は比較対象外（RFC 9975）', has(r, 'NOTE', '整合性の比較対象外'), True)
check('SHA-384 だけだと CDNSKEY の鍵を指す CDS が無い扱い', has(r, 'NG', 'CDNSKEY 59407'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A), ds(A, 4)], [KA], rrsig_keytags=[A['keytag']])
check('SHA-256 と SHA-384 を両方出すのは問題なし', 'NG' in levels(r), False)
check('その状態は「同じ鍵」で同期', r['state'], 'in-sync-keys')
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A), ds(A, 1)], [KA], rrsig_keytags=[A['keytag']])
check('SHA-1 の CDS は WARN（RFC 9905）', has(r, 'WARN', 'MUST NOT'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [ds(A)], [], rrsig_keytags=[A['keytag']])
check('CDS だけは NOTE（RFC 10026 4.1-3）', has(r, 'NOTE', 'CDS だけを出している'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [], [KA], rrsig_keytags=[A['keytag']])
check('CDNSKEY だけでも Continuity は判定できる', r['continuity'], [A['keytag']])
bad = ds(A)[:-1] + ('0' if ds(A)[-1] != '0' else '1')
r = m.analyze(Z, [ds(A)], [KA, ZSK], [bad], [KA], rrsig_keytags=[A['keytag']])
check('CDS のダイジェストを 1 文字変えると NG', has(r, 'NG', 'ダイジェストが一致しない'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], ['59407 8 2 ABC'], [KA], rrsig_keytags=[A['keytag']])
check('奇数桁の 16 進は NG', has(r, 'NG', '16 進として不正'), True)

# --- 削除の合図（RFC 8078 4 / Errata 5049） --------------------------------------------------
r = m.analyze(Z, [ds(A)], [KA, ZSK], ['0 0 0 00'], ['0 3 0 AA=='], rrsig_keytags=[A['keytag']])
check('正しい削除の合図', (r['state'], 'NG' in levels(r)), ('delete-pending', False))
r = m.analyze(Z, [], [KA, ZSK], ['0 0 0 00'], ['0 3 0 AA=='], rrsig_keytags=[A['keytag']])
check('DS が既に無い削除の合図', r['state'], 'delete-done')
r = m.analyze(Z, [ds(A)], [KA, ZSK], ['0 0 0 0'], [], rrsig_keytags=[A['keytag']])
check('RFC 8078 本文の "0 0 0 0" は Errata で訂正済み', has(r, 'NG', 'Errata 5049'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [], ['0 3 0 0'], rrsig_keytags=[A['keytag']])
check('"CDNSKEY 0 3 0 0" は Base64 として不正', has(r, 'NG', 'Base64'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], [], ['0 3 0 AAA='], rrsig_keytags=[A['keytag']])
check('値 00 以外の CDNSKEY 削除は NG', has(r, 'NG', '"0 3 0 AA=="'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], ['0 0 0 00', ds(A)], [], rrsig_keytags=[A['keytag']])
check('削除と鍵の混在は NG', has(r, 'NG', '混在'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], ['0 0 0 00'], [KA], rrsig_keytags=[A['keytag']])
check('CDS は削除、CDNSKEY は鍵 → 不整合（RFC 9975）', has(r, 'NG', '片方は削除'), True)
r = m.analyze(Z, [ds(A)], [KA, ZSK], ['0 0 0 00'], [], rrsig_keytags=[A['keytag']])
check('CDS の削除だけでも合図として読む', r['state'], 'delete-pending')

# --- 初回登録 -----------------------------------------------------------------------------
r = m.analyze(Z, [], [KA, ZSK], [ds(A)], [KA], rrsig_keytags=[A['keytag']])
check('DS が無いのに CDS がある＝初回登録の申し出', r['state'], 'bootstrap')
check('RFC 9615 に触れる', has(r, 'NOTE', 'RFC 9615'), True)
r = m.analyze(Z, [], [KA, ZSK], [], [], rrsig_keytags=[A['keytag']])
check('DNSKEY だけで DS が無い', has(r, 'NOTE', '親に DS が無い'), True)

# --- フィクスチャの読み込み -----------------------------------------------------------------
check('フィクスチャの行数（キー数）', len(db), 261)
st, ad, recs = db[('cloudflare.com.', 48)]
check('RRSIG の鍵タグを読める', [r[3].split()[6] for r in recs if r[0] == 46], ['2371'])
look = m.fixture_lookup(db)
c = m.collect('cloudflare.com', look)
check('collect: RRSIG の鍵タグ', c['rrsig'], [2371])
check('collect: NS は 5 本', len(c['ns']), 5)
check('collect: 末尾ドットなしでも同じ', m.collect('cloudflare.com.', look)['cds'], c['cds'])
check('collect: ルート', m.collect('.', look)['rrsig'], [38696])
# dns.google の JSON は RRSIG の「対象の型」を小文字で返す（実際に 'dnskey 13 2 3600 …' だった）
low = dict(db)
st, ad, recs = low[('cloudflare.com.', 48)]
low[('cloudflare.com.', 48)] = (st, ad, [(t, o, ttl, d.replace('DNSKEY', 'dnskey')) if t == 46 else (t, o, ttl, d)
                                          for t, o, ttl, d in recs])
check('RRSIG の型名が小文字でも署名鍵を拾う', m.collect('cloudflare.com', m.fixture_lookup(low))['rrsig'], [2371])

# --- 実測 63 ゾーン -----------------------------------------------------------------------
zones = []
for (name, t) in db:
    if t == 48 and name not in zones:
        zones.append(name)
check('ゾーン数', len(zones), 63)
buf = io.StringIO()
results = [m.run(z, look, buf.write) for z in zones]
by = m.summarize(results, buf.write)
check('CDS/CDNSKEY を出していたのは 5', sorted(by['in-sync']), ['cloudflare.com.', 'defo.ie.', 'ietf.org.', 'se.', 'uk.'])
check('残り 58 は CDS/CDNSKEY なし', len(by['none']), 58)
check('5 つとも CDS と CDNSKEY の両方', all(r['has_cds'] and r['has_cdnskey'] for r in results if r['state'] != 'none'), True)
check('どれにも NG が無い', [r['zone'] for r in results if 'NG' in levels(r)], [])
R = {r['zone']: r for r in results}
check('署名あり（DS あり）は 35', len([r for r in results if r['signed']]), 35)
check('主要30で CDS を出していたのは cloudflare.com だけ',
      [z for z in zones[:30] if R[z]['state'] != 'none'], ['cloudflare.com.'])
check('TLD で CDS を出していたのは uk と se', [z for z in zones if z.count('.') == 1 and R[z]['state'] != 'none'],
      ['uk.', 'se.'])
check('cloudflare.com と ietf.org は同じ鍵 2371', (R['cloudflare.com.']['want'], R['ietf.org.']['want']),
      ([(2371, 13)], [(2371, 13)]))
check('…でも DS のダイジェストは別（所有者名が違う）',
      R['cloudflare.com.']['cds'][0]['digest'] == R['ietf.org.']['cds'][0]['digest'], False)
check('japanpost.jp は DNSKEY あり・DS なし', has(R['japanpost.jp.'], 'NOTE', '親に DS が無い'), True)
check('xyz の DS 3599 は DNSKEY に無い', has(R['xyz.'], 'NOTE', 'DS 3599 は DNSKEY に無い'), True)
check('me の DS 45352 は待機中の KSK', has(R['me.'], 'NOTE', 'DS 45352 の鍵は DNSKEY にあるが'), True)
check('me の検証経路は 11657', R['me.']['ds_path'], [11657])
check('署名ありの全ゾーンに検証経路がある', [r['zone'] for r in results if r['signed'] and not r.get('ds_path')], [])
check('ルートの DNSKEY に署名しているのは 38696', R['.']['raw']['rrsig'], [38696])
check('ac-5.net は未署名', (R['ac-5.net.']['signed'], R['ac-5.net.']['raw']['dnskey']), (False, []))

# 実測値を 1 文字壊すと NG になること
broken = dict(db)
st, ad, recs = broken[('ietf.org.', 59)]
broken[('ietf.org.', 59)] = (st, ad, [(t, o, ttl, d[:-1] + ('5' if d[-1] != '5' else '6')) for t, o, ttl, d in recs])
r = m.run('ietf.org.', m.fixture_lookup(broken), io.StringIO().write)
check('ietf.org の CDS を 1 文字壊すと NG', 'NG' in levels(r), True)
broken = dict(db)
st, ad, recs = broken[('uk.', 48)]
broken[('uk.', 48)] = (st, ad, [x for x in recs if not (x[0] == 46)] +
                       [(46, 'uk.', 0, 'DNSKEY 8 1 7200 0 0 64744 uk.')])
r = m.run('uk.', m.fixture_lookup(broken), io.StringIO().write)
check('uk の DNSKEY の署名鍵を ZSK にすり替えると Continuity NG', has(r, 'NG', 'Continuity'), True)

# --- --ns-commands ------------------------------------------------------------------------
buf = io.StringIO()
ns = m.ns_commands('defo.ie', look, buf.write)
check('ns-commands: NS 5 本 × CDS/CDNSKEY で 10 行', buf.getvalue().count('dig @'), 10)
check('ns-commands: +norecurse を付ける', '+norecurse' in buf.getvalue(), True)

print()
if fails:
    print('%d / %d failed' % (len(fails), count))
    raise SystemExit(1)
print('all %d passed' % count)

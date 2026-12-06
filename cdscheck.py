#!/usr/bin/env python3
"""cdscheck.py - DS の自動更新に使う CDS / CDNSKEY（RFC 7344 / RFC 8078）を読んで検算する

使い方:
    ./cdscheck.py example.jp [example.org ...]              実測（DoH: dns.google）
    ./cdscheck.py --fixture fixtures/live-2026-12-06.txt     保存済みの応答を読む（オフライン）
    ./cdscheck.py --ns-commands example.jp                   権威サーバごとに打つ dig コマンドを出す

ゾーンの DS（親側）・DNSKEY・CDS・CDNSKEY・DNSKEY の RRSIG を取り、
  - CDS と CDNSKEY が同じ鍵の集合を指しているか（RFC 7344 4 節 MUST、RFC 9975 3.1）
  - 削除の合図（RFC 8078 4 節と Errata 5049: "CDS 0 0 0 00" / "CDNSKEY 0 3 0 AA=="）の形
  - CDS が指す鍵が DNSKEY にあるか、その鍵で DNSKEY RRset が署名されているか（RFC 7344 4.1 の Continuity）
  - CDS と親の DS が一致しているか（同期済み／更新待ち／削除待ち）
  - ダイジェスト種別・アルゴリズムが IANA レジストリでどう扱われているか
を表示します。

RRSIG の署名そのものは検証しません（鍵タグを突き合わせるだけ）。
RFC 9975 が求める「委任先の全権威サーバで同じ応答か」はリゾルバ経由では確かめられません。
--ns-commands で権威サーバごとの dig コマンドを出すので、手元で実行してください。
Python 標準ライブラリだけで動きます。
"""
import base64
import hashlib
import json
import sys
import urllib.request

TIMEOUT = 10
UA = 'cdscheck/1.0'
T_NS, T_DS, T_RRSIG, T_DNSKEY, T_CDS, T_CDNSKEY = 2, 43, 46, 48, 59, 60

# IANA "DNS Security Algorithm Numbers"（2026-12-03 更新時点）
# 値: (ニーモニック, Use for DNSSEC Signing, Use for DNSSEC Validation)
ALG = {
    0:  ("DELETE",             "",                ""),              # RFC 8078: CDS/CDNSKEY でのみ「DS を全部消せ」
    1:  ("RSAMD5",             "MUST NOT",        "MUST NOT"),
    3:  ("DSA",                "MUST NOT",        "MUST NOT"),
    5:  ("RSASHA1",            "MUST NOT",        "RECOMMENDED"),   # RFC 9905
    6:  ("DSA-NSEC3-SHA1",     "MUST NOT",        "MUST NOT"),
    7:  ("RSASHA1-NSEC3-SHA1", "MUST NOT",        "RECOMMENDED"),   # RFC 9905
    8:  ("RSASHA256",          "RECOMMENDED",     "RECOMMENDED"),
    10: ("RSASHA512",          "NOT RECOMMENDED", "RECOMMENDED"),
    12: ("ECC-GOST",           "MUST NOT",        "MUST NOT"),      # RFC 9906
    13: ("ECDSAP256SHA256",    "RECOMMENDED",     "RECOMMENDED"),
    14: ("ECDSAP384SHA384",    "MAY",             "RECOMMENDED"),
    15: ("ED25519",            "RECOMMENDED",     "RECOMMENDED"),
    16: ("ED448",              "MAY",             "RECOMMENDED"),
    17: ("SM2SM3",             "MAY",             "MAY"),
    18: ("MLDSA44",            "MAY",             "MAY"),
    19: ("MTLMLDSA44",         "MAY",             "MAY"),
    23: ("ECC-GOST12",         "MAY",             "MAY"),
}
# IANA "Digest Algorithms"（2026-01-13 更新時点）
# 値: (名前, hashlib 名 or None, Use for DNSSEC Delegation, Implement for DNSSEC Delegation)
DIGEST = {
    1: ("SHA-1",             "sha1",   "MUST NOT",    "MUST NOT"),   # RFC 9905
    2: ("SHA-256",           "sha256", "RECOMMENDED", "MUST"),
    3: ("GOST R 34.11-94",   None,     "MUST NOT",    "MUST NOT"),
    4: ("SHA-384",           "sha384", "MAY",         "MAY"),
    5: ("GOST R 34.11-2012", None,     "MAY",         "MAY"),
    6: ("SM3",               None,     "MAY",         "MAY"),
}
GOOD = ('MUST', 'RECOMMENDED')


# ---------------------------------------------------------------- 名前と鍵

def owner_wire(name):
    """所有者名を正規ワイヤ形式に（小文字化・末尾にルートラベル）。RFC 4034 6.2"""
    name = name.rstrip('.').lower()
    out = b''
    if name:
        for label in name.split('.'):
            b = label.encode('ascii')
            if not 0 < len(b) < 64:
                raise ValueError('ラベルの長さが不正: %r' % label)
            out += bytes([len(b)]) + b
    return out + b'\x00'


def key_tag(rdata):
    """RFC 4034 Appendix B（アルゴリズム 1 は対象外）"""
    ac = 0
    for i, b in enumerate(rdata):
        ac += b if (i & 1) else (b << 8)
    ac += (ac >> 16) & 0xFFFF
    return ac & 0xFFFF


def parse_dnskey(pres):
    """'flags proto alg base64...' → dict（DNSKEY と CDNSKEY は同じ形式。RFC 7344 3.2）"""
    p = pres.split()
    if len(p) < 4:
        raise ValueError('DNSKEY の項目が足りない: %r' % pres)
    flags, proto, alg = int(p[0]), int(p[1]), int(p[2])
    b64 = ''.join(p[3:])
    try:
        pub = base64.b64decode(b64, validate=True)
    except Exception:
        raise ValueError('公開鍵が Base64 として不正: %r' % b64)
    rdata = flags.to_bytes(2, 'big') + bytes([proto, alg]) + pub
    return {'flags': flags, 'proto': proto, 'alg': alg, 'pub': pub, 'b64': b64,
            'rdata': rdata, 'keytag': key_tag(rdata),
            'zone_key': bool(flags & 0x0100), 'sep': bool(flags & 0x0001),
            'revoke': bool(flags & 0x0080)}


def parse_ds(pres):
    """'keytag alg dtype hex...' → dict（DS と CDS は同じ形式。RFC 7344 3.1）"""
    p = pres.split()
    if len(p) < 4:
        raise ValueError('DS の項目が足りない: %r' % pres)
    hx = ''.join(p[3:]).lower()
    return {'keytag': int(p[0]), 'alg': int(p[1]), 'dtype': int(p[2]), 'digest': hx,
            'hex_ok': len(hx) % 2 == 0 and all(c in '0123456789abcdef' for c in hx)}


def ds_digest(owner, key, dtype):
    """digest = H(owner | DNSKEY RDATA)。RFC 4034 5.1.4。未対応の種別なら None"""
    h = DIGEST.get(dtype, (None, None))[1]
    if h is None:
        return None
    return hashlib.new(h, owner_wire(owner) + key['rdata']).hexdigest()


def ds_key(d):
    return (d['keytag'], d['alg'], d['dtype'], d['digest'])


# ---------------------------------------------------------------- 削除の合図（RFC 8078 4 節）

def delete_form(kind, recs):
    """戻り値: None（削除ではない）／'ok'／理由の文字列（削除のつもりだが形が不正）"""
    dels = [r for r in recs if r['alg'] == 0]     # アルゴリズム 0 が「削除」の合図（DS / DNSKEY では予約値）
    if not dels:
        return None
    if len(recs) != 1:
        return 'アルゴリズム 0 の %s が他のレコードと混在している（RFC 8078 4: 1 件だけでなければならない）' % kind.upper()
    r = recs[0]
    if kind == 'cds':
        if (r['keytag'], r['alg'], r['dtype'], r['digest']) == (0, 0, 0, '00'):
            return 'ok'
        if (r['keytag'], r['alg'], r['dtype'], r['digest']) == (0, 0, 0, '0'):
            return '"CDS 0 0 0 0" は RFC 8078 本文の形。Errata 5049（Verified）で "0 0 0 00" に訂正済み'
        return 'CDS の削除は "0 0 0 00" と決まっている（RFC 8078 4 / Errata 5049）'
    if (r['flags'], r['proto'], r['alg'], r['pub']) == (0, 3, 0, b'\x00'):
        return 'ok'
    return 'CDNSKEY の削除は "0 3 0 AA==" と決まっている（RFC 8078 4 / Errata 5049）'


# ---------------------------------------------------------------- 本体

def valid_path(zone, dslike, dnskey, rrsig_keytags):
    """RFC 10026 4.2.1: DNSKEY RRset に署名している鍵を指し、アルゴリズムとダイジェスト種別が
    「Use for DNSSEC Validation」で RECOMMENDED か MUST のものが 1 本以上あるか。指している鍵タグを返す"""
    out = []
    for d in dslike:
        if d['keytag'] not in rrsig_keytags:
            continue
        if ALG.get(d['alg'], ('', '', ''))[2] not in GOOD:
            continue
        if d['dtype'] not in (1, 2, 4):          # Use for DNSSEC Validation が RECOMMENDED のもの
            continue
        for k in dnskey:
            if (k['keytag'], k['alg']) == (d['keytag'], d['alg']) and \
                    ds_digest(zone, k, d['dtype']) == d['digest']:
                out.append(d['keytag'])
    return sorted(set(out))


def analyze(zone, ds_p, dnskey_p, cds_p, cdnskey_p, rrsig_keytags=None, ds_ttl=None):
    """提示形式のリストを受け取り、判定結果の dict を返す（ネットワークに出ない）"""
    out = {'zone': zone, 'notes': []}

    def note(level, msg):
        out['notes'].append((level, msg))

    errors = []
    ds, dnskey, cds, cdnskey = [], [], [], []
    for src, dst, parser in ((ds_p, ds, parse_ds), (cds_p, cds, parse_ds),
                             (dnskey_p, dnskey, parse_dnskey), (cdnskey_p, cdnskey, parse_dnskey)):
        for p in src:
            try:
                dst.append(parser(p))
            except ValueError as e:
                errors.append(str(e))
    out.update(ds=ds, dnskey=dnskey, cds=cds, cdnskey=cdnskey, ds_ttl=ds_ttl)
    for e in errors:
        note('NG', e)

    out['signed'] = bool(ds)
    out['has_cds'], out['has_cdnskey'] = bool(cds_p), bool(cdnskey_p)

    # CDS が無くても、今の DS が「新しく出されたら受け付けられるか」を見る（RFC 10026 4.2.1 の最後の段落）
    if ds and rrsig_keytags is not None:
        apex = {(k['keytag'], k['alg']): k for k in dnskey}
        out['ds_path'] = valid_path(zone, ds, dnskey, rrsig_keytags)
        for d in ds:
            k = apex.get((d['keytag'], d['alg']))
            if k is None:
                note('NOTE', 'DS %d は DNSKEY に無い鍵を指す（鍵の事前登録なら正常。RFC 6781 4.1.2 の Double-DS）' % d['keytag'])
            elif ds_digest(zone, k, d['dtype']) not in (None, d['digest']):
                note('NG', 'DS %d のダイジェストが DNSKEY から計算した値と一致しない' % d['keytag'])
            elif d['keytag'] not in rrsig_keytags:
                note('NOTE', 'DS %d の鍵は DNSKEY にあるが、DNSKEY RRset に署名していない（待機中の KSK）' % d['keytag'])
        if not out['ds_path']:
            note('NG', '今の DS には、DNSKEY RRset に署名している鍵を指すものが無い（検証の経路が無い）')
    elif not ds and dnskey and zone != '.':
        note('NOTE', 'DNSKEY はあるが親に DS が無い（署名はしているが信頼の連鎖がつながっていない）')
    if not cds_p and not cdnskey_p:
        out['state'] = 'none'
        note('OK', 'CDS も CDNSKEY も無い（RFC 7344 4.1: DS を変える必要が無い、の意味）')
        return out
    if bool(cds_p) != bool(cdnskey_p):
        note('NOTE', '%s だけを出している（RFC 10026 4.1-3: 親の好みが分からないなら両方出さなければならない MUST）'
             % ('CDS' if cds_p else 'CDNSKEY'))

    # 削除の合図
    dc = delete_form('cds', cds) if cds else None
    dk = delete_form('cdnskey', cdnskey) if cdnskey else None
    for d in (dc, dk):
        if d not in (None, 'ok'):
            note('NG', d)
    is_del = (dc is not None) or (dk is not None)
    if is_del:
        if (cds and dc is None) or (cdnskey and dk is None):
            note('NG', '片方は削除、もう片方は鍵の指定（RFC 9975 3.1: 不整合として扱わなければならない）')
        out['state'] = 'delete-pending' if ds else 'delete-done'
        if ds:
            note('NOTE', '削除の合図あり。親の DS はまだ残っている（DS %d 件）' % len(ds))
        else:
            note('NOTE', '削除の合図あり。親の DS は既に無い（合図を下げ忘れている可能性）')
        return out

    # CDS と CDNSKEY の整合（RFC 7344 4 / RFC 9975 3.1）
    # CDS は「Implement for DNSSEC Delegation」が MUST のダイジェスト種別（= SHA-256）だけを比べる
    eligible = [c for c in cds if DIGEST.get(c['dtype'], ('', '', '', ''))[3] == 'MUST']
    ignored = [c for c in cds if c not in eligible]
    for c in ignored:
        name = DIGEST.get(c['dtype'], ('種別 %d' % c['dtype'],))[0]
        note('NOTE', 'CDS %d/%d/%d（%s）は整合性の比較対象外（RFC 9975 3.1）'
             % (c['keytag'], c['alg'], c['dtype'], name))
    for c in cds:
        if not c['hex_ok']:
            note('NG', 'CDS %d のダイジェストが 16 進として不正' % c['keytag'])
        use = DIGEST.get(c['dtype'], ('', '', 'MAY'))[2]
        if use in ('MUST NOT',):
            note('WARN', 'CDS %d のダイジェスト種別 %d は Use for DNSSEC Delegation が %s（RFC 9905）'
                 % (c['keytag'], c['dtype'], use))

    def refs_cdnskey(c):
        for k in cdnskey:
            if k['keytag'] == c['keytag'] and k['alg'] == c['alg'] and \
                    ds_digest(zone, k, c['dtype']) == c['digest']:
                return k
        return None

    if cds and cdnskey:
        lost = [c for c in eligible if refs_cdnskey(c) is None]
        orphan = [k for k in cdnskey
                  if not any(c['keytag'] == k['keytag'] and c['alg'] == k['alg'] and
                             ds_digest(zone, k, c['dtype']) == c['digest'] for c in eligible)]
        for c in lost:
            note('NG', 'CDS %d/%d/%d が指す鍵が CDNSKEY に無い（RFC 7344 4: 両方出すなら一致しなければならない）'
                 % (c['keytag'], c['alg'], c['dtype']))
        for k in orphan:
            note('NG', 'CDNSKEY %d（alg %d）を指す SHA-256 の CDS が無い（RFC 9975 3.1: 不整合）'
                 % (k['keytag'], k['alg']))
        if not lost and not orphan:
            note('OK', 'CDS と CDNSKEY は同じ鍵 %s を指している' %
                 '・'.join(sorted(set('%d' % k['keytag'] for k in cdnskey))))

    # 鍵の集合（CDNSKEY があればそれ、無ければ CDS から）
    want = {(k['keytag'], k['alg']) for k in cdnskey} or {(c['keytag'], c['alg']) for c in cds}
    out['want'] = sorted(want)

    # CDS が指す鍵は DNSKEY にあるか（RFC 8078 3.1: 無くても親は拒否すべきでない＝予備鍵の事前公開）
    in_apex = {(k['keytag'], k['alg']): k for k in dnskey}
    for c in cds:
        k = in_apex.get((c['keytag'], c['alg']))
        if k is None:
            note('NOTE', 'CDS %d は DNSKEY に無い鍵を指す（予備鍵の事前公開なら正常。RFC 8078 3.1）' % c['keytag'])
        elif ds_digest(zone, k, c['dtype']) not in (None, c['digest']):
            note('NG', 'CDS %d の鍵タグとアルゴリズムは DNSKEY と合うが、ダイジェストが一致しない' % c['keytag'])

    # Continuity（RFC 7344 4.1 / RFC 10026 4.2.1）:
    # CDS の通りに DS を置いたとき、DNSKEY RRset に署名している鍵を指す DS が 1 本以上あるか
    if rrsig_keytags is not None:
        if cds:
            path = valid_path(zone, cds, dnskey, rrsig_keytags)
        else:   # CDNSKEY だけのとき: 親が SHA-256 で DS を作る前提で見る
            path = [k['keytag'] for k in cdnskey
                    if k['keytag'] in rrsig_keytags and (k['keytag'], k['alg']) in in_apex and
                    ALG.get(k['alg'], ('', '', ''))[2] in GOOD]
        out['continuity'] = sorted(set(path))
        if path:
            note('OK', 'DNSKEY RRset に署名している鍵 %s を CDS が指している（Continuity）'
                 % '・'.join(str(t) for t in sorted(set(path))))
        else:
            note('NG', 'CDS の通りに DS を置くと、DNSKEY RRset に署名している鍵を指す DS が無くなる'
                 '（RFC 7344 4.1 Continuity。親は無視しなければならない）')

    # 親の DS との比較
    cur = {(d['keytag'], d['alg']) for d in ds}
    if not ds:
        out['state'] = 'bootstrap'
        note('NOTE', '親に DS が無いのに CDS/CDNSKEY がある＝初回登録の申し出。RFC 9615 の _dsboot で'
             '認証されない限り、親は DS を作るべきでない（RFC 7344 9 / RFC 9615 4）')
    elif cds and {ds_key(d) for d in ds} == {ds_key(c) for c in cds}:
        out['state'] = 'in-sync'
        note('OK', '親の DS と CDS が完全に一致（同期済み。RFC 7344 5: 子は CDS を消してもよい MAY）')
    elif cur == want:
        out['state'] = 'in-sync-keys'
        note('OK', '親の DS と同じ鍵を指している（ダイジェスト種別の違いだけ。RFC 7344 6.2.1）')
    else:
        out['state'] = 'update-pending'
        add, drop = sorted(want - cur), sorted(cur - want)
        note('NOTE', '親の DS と違う鍵を指している（更新の申し出）: 追加 %s／削除 %s' %
             (' '.join('%d/%d' % x for x in add) or 'なし', ' '.join('%d/%d' % x for x in drop) or 'なし'))
    return out


# ---------------------------------------------------------------- 取得

def parse_fixture(path):
    """'name | type | status | ad | AN: type owner ttl rdata || ...' → {(name, type): (status, ad, [(type, owner, ttl, rdata)])}"""
    db = {}
    for line in open(path, encoding='utf-8'):
        line = line.rstrip('\n')
        if not line.strip() or line.startswith('#'):
            continue
        p = [x.strip() for x in line.split(' | ')]
        if len(p) != 5 or not p[4].startswith('AN:'):
            raise ValueError('フィクスチャの形式が不正: %r' % line[:60])
        recs = []
        for r in p[4][3:].split(' || '):
            r = r.strip()
            if r:
                t, o, ttl, data = r.split(None, 3)
                recs.append((int(t), o, int(ttl), data))
        db[(p[0].lower(), int(p[1]))] = (int(p[2]) if p[2].lstrip('-').isdigit() else p[2], p[3] == '1', recs)
    return db


def doh(name, rtype):
    url = 'https://dns.google/resolve?name=%s&type=%d&do=1' % (name, rtype)
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        j = json.load(r)
    recs = [(a['type'], a['name'], a.get('TTL', 0), a.get('data', '')) for a in j.get('Answer', [])]
    return (j.get('Status'), bool(j.get('AD')), recs)


def collect(zone, lookup):
    """lookup(name, type) → (status, ad, recs) からゾーン 1 つ分を集める"""
    apex = zone.rstrip('.').lower() + '.' if zone not in ('.', '') else '.'

    def rr(t):
        st, ad, recs = lookup(apex, t)
        return st, ad, [x for x in recs if x[0] == t and x[1].lower() == apex], recs
    res = {'zone': apex}
    st, ad, ds, _ = rr(T_DS) if apex != '.' else (0, False, [], [])
    res['ds'] = [x[3] for x in ds]
    res['ds_ttl'] = ds[0][2] if ds else None
    st, ad, dk, allr = rr(T_DNSKEY)
    res['dnskey'] = [x[3] for x in dk]
    res['ad'] = ad
    res['rrsig'] = sorted({int(x[3].split()[6]) for x in allr
                           if x[0] == T_RRSIG and x[3].split()[0].upper() == 'DNSKEY'})   # dns.google は 'dnskey' と小文字で返す
    res['cds'] = [x[3] for x in rr(T_CDS)[2]]
    res['cdnskey'] = [x[3] for x in rr(T_CDNSKEY)[2]]
    res['ns'] = [x[3] for x in rr(T_NS)[2]]
    return res


def fixture_lookup(db):
    def lookup(name, t):
        return db.get((name.lower(), t), ('NA', False, []))
    return lookup


# ---------------------------------------------------------------- 表示

STATE = {'none': 'CDS/CDNSKEY なし', 'in-sync': '同期済み（CDS＝DS）', 'in-sync-keys': '同期済み（同じ鍵）',
         'update-pending': '更新の申し出あり', 'delete-pending': '削除の申し出（DS あり）',
         'delete-done': '削除の合図（DS なし）', 'bootstrap': '初回登録の申し出（DS なし）'}


def run(zone, lookup, w=sys.stdout.write):
    c = collect(zone, lookup)
    r = analyze(c['zone'], c['ds'], c['dnskey'], c['cds'], c['cdnskey'],
                rrsig_keytags=c['rrsig'] if c['dnskey'] else None, ds_ttl=c['ds_ttl'])
    r['raw'] = c
    w('=' * 60 + '\n%s\n' % c['zone'] + '=' * 60 + '\n')
    w('  DS      : %s\n' % (' / '.join(c['ds']) if c['ds'] else ('（ルート）' if c['zone'] == '.' else 'なし')))
    if c['ds_ttl'] is not None:
        w('  DS TTL  : %d 秒（リゾルバのキャッシュに残っている時間）\n' % c['ds_ttl'])
    w('  DNSKEY  : %s\n' % (' '.join('%d(%s%d)' % (k['keytag'], 'KSK/' if k['sep'] else '', k['alg'])
                                     for k in r['dnskey']) or 'なし'))
    if c['rrsig']:
        w('  DNSKEY に署名した鍵 : %s\n' % ' '.join(str(t) for t in c['rrsig']))
    w('  CDS     : %s\n' % (' / '.join(c['cds']) or 'なし'))
    w('  CDNSKEY : %s\n' % (' / '.join('%d %d %d %s…' % (k['flags'], k['proto'], k['alg'], k['b64'][:12])
                                       if k['alg'] else '%d %d %d %s' % (k['flags'], k['proto'], k['alg'], k['b64'])
                                       for k in r['cdnskey']) or 'なし'))
    w('  状態    : %s\n' % STATE.get(r['state'], r['state']))
    for lv, msg in r['notes']:
        w('    [%s] %s\n' % (lv, msg))
    return r


def summarize(results, w=sys.stdout.write):
    w('\n集計（%d ゾーン）\n' % len(results))
    by = {}
    for r in results:
        by.setdefault(r['state'], []).append(r['zone'])
    for k in ('none', 'in-sync', 'in-sync-keys', 'update-pending', 'delete-pending', 'delete-done', 'bootstrap'):
        if k in by:
            w('  %-15s %2d  %s\n' % (k, len(by[k]), ' '.join(by[k])))
    signed = [r for r in results if r['signed'] or r['zone'] == '.']
    w('  署名あり（DS あり、またはルート） : %d\n' % len(signed))
    w('  CDS と CDNSKEY の両方       : %d\n' % len([r for r in results if r['has_cds'] and r['has_cdnskey']]))
    w('  片方だけ                    : %d  %s\n' % (
        len([r for r in results if r['has_cds'] != r['has_cdnskey']]),
        ' '.join(r['zone'] for r in results if r['has_cds'] != r['has_cdnskey'])))
    ng = [r['zone'] for r in results if any(lv == 'NG' for lv, _ in r['notes'])]
    w('  NG あり                     : %d  %s\n' % (len(ng), ' '.join(ng)))
    return by


def ns_commands(zone, lookup, w=sys.stdout.write):
    """RFC 9975 3.1: 委任先の全権威サーバに直接聞く。DoH からはできないのでコマンドを出す"""
    c = collect(zone, lookup)
    w('# %s の権威サーバ（リゾルバが返した NS。厳密には親側の NS を使う）\n' % c['zone'])
    for ns in sorted(c['ns']):
        for t in ('CDS', 'CDNSKEY'):
            w('dig @%s %s %s +dnssec +norecurse +short\n' % (ns.rstrip('.'), c['zone'], t))
    return c['ns']


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 0
    if argv[1] == '--fixture':
        db = parse_fixture(argv[2])
        zones = []
        for (name, t) in db:
            if name not in zones and t in (T_DNSKEY,):
                zones.append(name)
        lookup = fixture_lookup(db)
        results = [run(z, lookup) for z in (argv[3:] or zones)]
        if len(results) > 1:
            summarize(results)
        return 0
    if argv[1] == '--ns-commands':
        for z in argv[2:]:
            ns_commands(z, doh)
        return 0
    results = []
    for z in argv[1:]:
        try:
            results.append(run(z, doh))
        except Exception as e:
            print('%s: 取得失敗 %s: %s' % (z, type(e).__name__, e))
    if len(results) > 1:
        summarize(results)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))

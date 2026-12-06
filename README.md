# cdscheck

DNSSEC の DS を自動更新するための **CDS / CDNSKEY レコード（RFC 7344 / RFC 8078）** を読み、
**RFC 9975**（2026年5月、整合性の要件）と **RFC 10026 / BCP 246**（2026年7月、運用の推奨）の条件で検算するスクリプトです。
Python 標準ライブラリだけで動き、外部パッケージのインストールは不要です。

## 使い方

```
git clone https://github.com/ac5net/cdscheck.git
cd cdscheck
python3 cdscheck.py <ゾーン名> [<ゾーン名> ...]
```

例

```
python3 cdscheck.py cloudflare.com ietf.org
python3 cdscheck.py --fixture fixtures/live-2026-12-06.txt
python3 cdscheck.py --ns-commands defo.ie
```

ゾーンの DS・DNSKEY・CDS・CDNSKEY と、DNSKEY を覆う RRSIG を DoH（dns.google、`do=1`）で引きます。
`--fixture` はネットワークに出ず、保存済みの応答を読みます。

RRSIG の署名そのものは検証しません（DNSKEY を覆う RRSIG の鍵タグを突き合わせるだけです）。
RFC 9975 が求める「委任先の全権威サーバに直接聞いて一致を確かめる」ことはリゾルバ経由ではできないので、
`--ns-commands` で権威サーバごとの `dig` コマンドを出します。手元で実行してください。

## 何をしているか

- CDS と CDNSKEY が同じ鍵の集合を指しているか（RFC 7344 4 節 MUST、RFC 9975 3.1）。比較する CDS は「Implement for DNSSEC Delegation」が MUST のダイジェスト種別（SHA-256）だけ
- 削除の合図の形（RFC 8078 4 節と Errata 5049: `CDS 0 0 0 00` / `CDNSKEY 0 3 0 AA==`）。本文の `0 0 0 0` / `0 3 0 0` は訂正済みとして扱う
- CDS が指す鍵が DNSKEY にあるか（無ければ予備鍵の事前公開として NOTE。RFC 8078 3.1）
- 継続性（RFC 7344 4.1 / RFC 10026 4.2.1）: CDS のとおりに DS を置いたとき、DNSKEY RRset に署名している鍵を指す DS が 1 本以上あるか
- 親の DS との比較（同期済み／更新の申し出／削除の申し出／初回登録の申し出）
- CDS が無いゾーンでも、今の DS を「新しく出されたもの」として同じ条件で判定する（RFC 10026 4.2.1）

## 実測（2026年12月6日）

主要30ドメイン、署名済みの参照ドメイン8個、ルートと TLD 24 個の計 63 ゾーンを調べました。

- **CDS / CDNSKEY を出していたのは 5 つ**（cloudflare.com、ietf.org、defo.ie、uk、se）。5 つとも CDS と CDNSKEY の両方を出し、親の DS と完全に一致
- 主要30ドメインで出していたのは cloudflare.com だけ。TLD では uk と se だけ
- 署名済み 35 ゾーンのうち 30 ゾーンは CDS / CDNSKEY を出していない
- cloudflare.com と ietf.org は同じ鍵（鍵タグ 2371）を使うが、所有者名が違うので DS のダイジェストは別
- 削除の合図、CDS と CDNSKEY の食い違い、継続性の違反は 0 件

`fixtures/live-2026-12-06.txt` はその日に dns.google から取得した応答です（RRSIG は DNSKEY を覆うものだけ、署名本体は省略）。

## テスト

```
python3 test_cdscheck.py
```

ネットワークに出ないのでオフラインで実行できます。RFC 4034 5.4 節と RFC 4509 2.3 節の DS の例、
RFC 8078 の削除の形と Errata 5049、RFC 7344 Appendix B の Double-DS ロールオーバーの手順表（7 段階）、
実データ 63 ゾーンを 82 件のアサーションで確認します。

## 解説記事

RFC の要件の読み合わせ、実測の詳細、落とし穴の経緯はブログに書いています。

https://ac-5.net/security/cds-cdnskey-ds-automation-check/

## ライセンス

MIT

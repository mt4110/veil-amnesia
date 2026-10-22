# 一次資料・依存と未固定事項

確認日：2026-10-22。文書・APIを参照した記録であり、依存を導入・ビルド・監査した記録ではない。
Cargo.toml、Cargo.lock、flake.nix、flake.lockはまだ存在しない。

## 1. 実装で照合する一次資料

| 資料 | 確認した内容・設計への適用 |
| --- | --- |
| [fuser 0.18.0](https://docs.rs/fuser/0.18.0/fuser/) | Filesystem、Config、Session、SessionUnmounter、FopenFlags等の同期APIがある。旧版の例から型を推測しない |
| [fuserの変更履歴](https://github.com/cberner/fuser/blob/master/CHANGELOG.md) | BackgroundSessionのAPIとteardownに変更がある。masterの修正を特定releaseに含まれると推定しない |
| [chacha20poly1305 0.11.0](https://docs.rs/crate/chacha20poly1305/0.11.0) | XChaCha20-Poly1305の24byte nonce。zeroizeが関わるfeatureとDropを採用時にsourceで照合する |
| [zeroize 1.9.1](https://docs.rs/zeroize/1.9.1/zeroize/) | コンパイラに除去されないzero化。以前のコピー・register・swap対策まで保証するcrateではない |
| [getrandom](https://docs.rs/getrandom/latest/getrandom/) | OS乱数とfill API。採用する正確な版・対象OS・MSRVはM0で固定 |
| [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html#section-4) | 同じ鍵でnonceを再利用しない必要性。XChaChaの仕様そのものとして引用しない |
| [wait(2)](https://man7.org/linux/man-pages/man2/waitid.2.html) | P_PIDFD、WNOWAIT、reap前の所有維持 |
| [PR_SET_PDEATHSIG](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html) | 親thread終了時の通知。設定前の親終了には別の確認が必要 |
| [signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html) | SIGKILLは捕捉できない。zeroize実行とprocess終了を区別する |
| [mlock(2)](https://man7.org/linux/man-pages/man2/mlock.2.html) | pageのlock、制限・失敗を扱う。RAM全体の消去と同一視しない |
| [core(5)](https://man7.org/linux/man-pages/man5/core.5.html) | dump制御とpipe handlerの扱い。RLIMIT_COREだけで全dump経路を閉じたとしない |
| [NIST SP 800-88 Rev.2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf) | cryptographic eraseには鍵管理・コピー等の条件がある。適合認定を受けたとは主張しない |

crate参照の固定版は、文書を読む対象の候補であり、採用済みlockfileではない。
API個別ページが取得できなかった箇所もあるため、M0で固定版のsource・MSRV・featureと
teardown経路を再確認する。今回の設計は未確認の関数signatureに依存する擬似実装を掲載しない。

## 2. 依存の候補と採否条件

| 候補 | 必要な理由 | M0で固定・確認する事項 |
| --- | --- | --- |
| fuser | FUSE接続と同期callback。プロトコルを独自実装しない | 0.18.0を第一候補に、libfuse/helper経路、同期dispatch、init、direct I/O、unmountの所有確認とDropを照合 |
| chacha20poly1305 | 認証付き暗号を再利用する | 0.11.0を第一候補に、必要feature、cipher状態のzeroize、CPU条件を照合 |
| zeroize | 所有鍵・bufferの消去 | 1.9.1を候補に、採用toolchainと各型の実装を照合 |
| getrandom | OS CSPRNG | 正確な版、fillの失敗、対応kernel、fallbackの条件を照合 |
| libc | Linuxの限定syscall | 正確な版、型・定数、所有FDとunsafe境界を照合 |
| serde / serde_json | 型付きの制御・result。独自JSON parserを避ける | 正確な版、長さ制限、未知field拒否、秘密型をSerializeしないことを照合 |

暗号ライブラリ等の複数候補はMIT/Apache-2.0系で提供されているが、全依存・推移依存の
採用版ライセンスは今回未集計。fuserも含め、各採用版のライセンス本文と推移依存をM0で台帳化する。
既知の脆弱性・RustSec advisoryの最新状態も今回未監査。未確認を「問題なし」に変えない。
プロジェクト自身のライセンスは未決定で、添付案のMITを採用済みとは扱わない。
公開の判断前に決定し、第三者の帰属を保持する。

RustとNixは方針として使用するが、toolchainとnixpkgs revisionは未固定。
M0で対象のLinux環境に合う版を一次資料から選び、lockで再現可能な入力を残す。
Nixを使っただけでruntime権限やFUSE動作が保証されるとは説明しない。

## 3. 既存代替の比較元

- [GlobaLeaks eph-fs](https://github.com/globaleaks/globaleaks-eph-fs)：一時的な暗号化FUSE。
  参照source revision `64e5e5f979e2690a5520b87d09672c66e5955728` ではChaCha20-Poly1305と
  書換えごとのnonce生成を確認した。互換性・性能・自用適合を今回試験したわけではない。
- [gocryptfsのCLI](https://github.com/rfjakob/gocryptfs/blob/master/Documentation/MANPAGE.md)：
  外部パスワード入力とmasterkeyのstdin入力。安全な一時鍵wrapperは今回未実装・未検証。
- [Linux tmpfs](https://www.kernel.org/doc/html/latest/filesystems/tmpfs.html)：
  noswapと一時領域。対象アプリの別の保存経路は追加で確認する必要がある。
- [bubblewrap](https://github.com/containers/bubblewrap)：mount namespaceと実行環境の構築。
  保護条件は呼出し側の設定に依存する。
- [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec)：
  TemporaryFileSystem、RuntimeDirectory、書込み先制約等。今回の実装へ依存として追加しない。
- [DuckDBの一時ファイル暗号化](https://duckdb.org/2025/11/19/encryption-in-duckdb#encrypting-temporary-files)：
  一時鍵の利用。DuckDB以外のfileや入力全体を保護する機能と混同しない。

比較先の存在は自作の中止理由ではなく、設計と自用の負担を比較する材料。
他実装のsourceを転用する場合は、そのライセンス条件を先に確認する。
今回、競合コードのコピーや依存追加は行っていない。

# 実装担当向け手順

状態：実装開始前の引継ぎ。今回の文書作成依頼はコード実装や実行試験を承認していない。
これはAIを含む次の担当者が、勝手な補完や範囲拡大を避けて実装するための手順。

## 1. 最初に読む文書

1. [計画](PLAN.md)：自作・自用が直接目的。一般DLPや唯一性を完成条件にしない。
2. [マイルストーン](MILESTONES.md)：着手できる段階と受入を確認する。
3. [詳細設計](DESIGN.md)：R01〜R12、CLI、状態、所有、形式を実装契約として読む。
4. [検証計画](VALIDATION.md)：該当段階のcaseと証拠を先に確認する。
5. [一次資料と依存](REFERENCES.md)：確認済みの事実とM0で固定する事項を区別する。

現行のAGENTS等、git status、作業権限も確認する。既存の変更・証拠を保全する。
矛盾がある場合は、該当文書・要件・影響を示して修正案を出し、安全条件を緩めて進めない。

## 2. M0で残す決定記録

実装を依頼された後、次を一つの短い記録にする。

- 自用ジョブ：入力の作成元、処理、出力、既存コピー、子プロセス、必要なfile操作。
- 環境：LinuxのOS/kernel/arch、FUSE helper、state-dir、swap/core条件、実行UID、権限。
- 依存：正確な版、feature、MSRV、ライセンス、RustSec等の既知advisoryの確認日と結果。
- Nix：入力revisionとlock、Rust版、FUSEのbuild/runtime経路。未確認なら利用可能と書かない。
- 制約：fuserのinit/teardown/direct I/Oが設計契約を満たすか。unmountの自動再試行も確認。
- 起動順：FUSE helperを鍵生成前に終え、失効後までworkerでfork/execしない。製品binaryはpanic=abort。
- 作業上限：環境準備を含む範囲と終了条件。今回の会話から実装予算を推定しない。

候補版のAPIが設計に合わなければ、固定前に最小の代案と文書差分を示す。
新しい機能を追加することで矛盾を隠さない。依存の最新化自体を目的にしない。

## 3. 実装単位と順序

最初は単一Cargo packageとする。以下は将来作成する予定pathであり、現時点には存在しない。

| 順序 | 予定path | 責務・入出力 | 対応検証 |
| --- | --- | --- | --- |
| 1 | `src/crypto.rs`, `src/store.rs` | 明示したblock/AAD/nonce、固定長record、checked offset、quota。復号失敗を型で返す | V06〜V10、V14 |
| 2 | `src/fs.rs` | メモリ上のnode/handle/名前/size、通常操作の意味。FUSE reply型から分離 | V09〜V12、V14 |
| 3 | `src/locked_key.rs`, `src/linux.rs` | page所有、lock/zeroize、pidfd/waitid/signalfd、限定syscall wrapper | V04、V17〜V19 |
| 4 | `src/worker.rs` | FS mutex、FUSE adapter、ready/失効/unmount。keyを外へ返さない | V12、V13、V15、V21、V22 |
| 5 | `src/control.rs` | 長さ制限付きprotocol、順序、EOF。秘密を含まないmessage | V05、V20 |
| 6 | `src/preflight.rs`, `src/cli.rs` | 引数と読取り診断、pathの所有検査 | V01〜V03 |
| 7 | `src/supervisor.rs`, `src/report.rs`, `src/main.rs` | 子の所有、起動条件、停止、終了コード、最終result | V15〜V23 |
| 8 | `tests/` と実行手順 | 合成job、一連の実Linux受入、環境記録 | V24および必要case全体 |

1〜2はM1、3〜4はM2、5〜7はM3の順で受入を揃える。
順序3のpidfd等、M3で使う処理は必要になるまで先に実装しない。
各段階の責務を満たす最小差分にし、後段向けの空のtrait群・plugin構造を作らない。

## 4. 内部インターフェースの意味

次は概念的な境界であり、未確認のcrate API signatureではない。

- `reserve_records(count)`：checked演算とquotaを検査し、再利用しないcounter/offsetの予約を返す。
- `encrypt_block(key, counter, inode, block_index, plaintext)`：固定長record。keyを所有・複製しない。
- `decrypt_block(key, reference, inode, block_index)`：counterとAEADを検証して管理されたbufferを返す。
- `apply_write(handle, offset, bytes)`：全recordの書込みが成功してからmetadataを公開する。
- `apply_truncate(inode, size)`：再拡張時の0を保証する。失敗時は旧metadataを維持する。
- `revoke(reason)`：mutex下でkey/cipher/scratchの処理とstate遷移を完了してから応答する。
- `stop_owned_mount(identity)`：mount IDを照合。通常unmountとthread終了の観測を返す。
- `finish(child_status, observations)`：未確認をnull/unconfirmedのままresultへ落とす。

エラーは利用者入力、環境、quota、認証、backend、protocol、deadline、所有不一致を識別する。
crateのErrorをそのままDisplay/Debugして、filename・argv・内容を流す設計にしない。

## 5. 実装時の禁止事項

- `cargo install`可能、全POSIX対応、macOS対応、実用済み、完全消去済みと先に説明しない。
- 鍵をコマンド引数・環境変数・一時file・Debug・snapshotへ出さない。
- ciphertextと平文のfallback、固定nonce、zero key、乱数失敗の無視を作らない。
- 対応しないFUSE操作へ成功を返して試験を通さない。
- workerのSIGKILLを正常なzeroizeとして報告しない。
- workloadが先に終了したという理由で、group signal前にleaderをreapしない。
- timeout後にlazy unmountや未知PIDへのkillで見かけ上の成功を作らない。
- host全体のswap、core、FUSE設定やサービス登録を自動変更しない。
- 自動削除、バックグラウンド常駐、通信、TUI、macOS、IDE、cgroup統合を初期範囲へ足さない。
- 故障注入やkey dumpを通常の製品optionとして公開しない。

## 6. 各段階の提出物

差分、対応した要件、実行した検証と実際の結果、環境・固定版、未実施・未対応、次の判断事項を残す。
設計の変更が必要なら、先に理由と影響する受入を更新する。
M4の自用判断まで到達しても、公開・push・リリースは依頼された権限の範囲を確認する。

文書だけを読んだ担当者が最初に実行するのは、権限と環境の確認。
この文書に未来のコマンドや予定pathがあることを、実装済みや操作の承認と解釈しない。

# veil-amnesia 詳細設計

設計日：2026-10-22。状態：未実装の初期契約。
目的と段階は[計画](PLAN.md)・[マイルストーン](MILESTONES.md)、検証は
[受入検証](VALIDATION.md)、実装順は[実装担当向け手順](IMPLEMENTATION.md)を参照する。
外部APIの確認範囲と未固定事項は[一次資料と依存](REFERENCES.md)に分ける。

## 1. 設計の読み方

「必須」は初期実装の受入条件。「対象外」は成功を装わず明示的に拒否する機能。
この文書は環境設定や実装開始の権限を与えない。
仕様変更は要件・対応検証・影響するマイルストーンを一緒に更新する。

自用の本番入力は未決定。最初の受入fixtureは、マウント内で合成CSVを作り、
同じマウントへ変換結果を書く短いCLIとする。ファイルパスを受け取る既存の長寿命
サービスやIDEは、このfixtureに置き換えて「対応」と報告しない。

## 2. 要件

| ID | 必須の振る舞い |
| --- | --- |
| R01 | 不適合な環境・引数・既存パスを検出したら、対象コマンドを起動しない |
| R02 | supervisorは鍵を持たず、workerで生成した鍵を永続化・外部送信しない |
| R03 | 管理バックエンドに書くファイル内容は認証付き暗号文だけとする |
| R04 | 同一鍵でnonceを再利用しない。失敗した書込みのnonceも再利用しない |
| R05 | 対応するファイル操作の内容・サイズ・エラーを定義し、未対応操作を黙って成功させない |
| R06 | workerの初期化と対象マウントを確認してから、対象コマンドを起動する |
| R07 | 対象コマンドの終了・停止要求で失効を開始する。失効後、新しい平文を返さない |
| R08 | 親切断・worker異常・期限超過を区別し、消去未確認を成功として報告しない |
| R09 | 所有していないプロセス・既存マウント・既存ファイルを停止・削除・上書きしない |
| R10 | 鍵、内容、ファイル名、コマンド引数、環境変数を製品の診断ログへ出さない |
| R11 | メモリ・ストア・要求の上限を持ち、障害後に暗号化を迂回して処理を継続しない |
| R12 | 限定された自用ジョブと実Linux上の結果・制約を記録する |

## 3. 信頼境界と前提

対象は、自分の非root UIDで起動する、信頼するフォアグラウンド処理。
悪意ある同一UID、root、侵害されたkernel・ホスト、鍵を含むRAMスナップショットは対象外。
FUSEは保存先を限定する道具であり、対象コマンドのOS sandboxではない。

初期環境はLinux 6.6以降の64bit環境を候補とする。M0で一つの実環境を固定する。
root実行を拒否し、`/dev/fuse`と固定したFUSE helperで非rootマウントできることを要求する。

実行前に `/proc/swaps` がheaderだけであることを確認する。swapが有効なら拒否する。
これは鍵だけでなく、ライブラリ・アプリの平文メモリがswapへ出る経路を初期環境から
除くための制約。ホストのswapを止めるコマンドは実行しない。
確認後に管理者がswapを有効化しないことを運用前提とし、OSの全変化を監視する機能は作らない。

workerと対象コマンドは `RLIMIT_CORE` のsoft/hardを0にする。
worker自身は `PR_SET_DUMPABLE=0` も設定する。coreのpipe handlerはRLIMIT_COREだけでは
抑止できない場合があるため、`/proc/sys/kernel/core_pattern` が `|` で始まる環境を初期版では
拒否する。dump設定を変更しない。kernel crash dump、休止、VMメモリ保存は保護対象外。
対象コマンドはこの前提を自ら変更しない協調的な処理に限定する。

ファイルを別の保存先へ書く、stdout/stderrへ出す、通信することは禁止できない。
対象コマンドの標準入出力はそのまま継承するので、その内容は端末・呼出し元に残り得る。
初期fixtureでは秘密値を標準出力へ出さない。`TMPDIR`等の設定だけを隔離と呼ばない。

## 4. CLI契約

以下は**将来実装するインターフェース**。現時点では実行できない。

```text
veil-amnesia doctor --state-dir <absolute-private-directory>
veil-amnesia run --state-dir <absolute-private-directory> \
  --max-ciphertext-bytes <positive-decimal-bytes> -- <program> [args...]
```

- `--`以降はシェルを介さずそのまま起動。プログラム未指定・未知option・重複optionは拒否。
- `--state-dir`は必須。既存の通常ディレクトリで、実行UID所有・mode 0700を要求する。
- `--max-ciphertext-bytes`は必須。単位suffixを受け付けない。上限はrecord数へ切り下げ、1 record未満は拒否。
- 上限値はsigned 64bit file offsetに収まることを検証。加算・乗算・offset変換はchecked演算。
- 任意のマウント先、既存PIDへのattach、鍵入力、復旧、cleanup、cipher選択のoptionは提供しない。
- ネットワーク通信、テレメトリ、daemon常駐、サービス登録は行わない。

`doctor`は読取りだけを行い、OS、UID、kernel、swap、core設定、FUSE device/helper、
state-dirの所有・権限・symlink・既存マウント状態を検査する。マウントは試みない。
`doctor`成功はマウント成功ではない。`run`でも開始直前に必要な検査を繰り返す。

`run`はstate-dir直下にCSPRNGで作る128bit IDを使い、新しい `session-<hex>` をmode 0700で作る。
既存名は再利用せず、有限回の衝突で開始エラーにする。session内は以下だけ。

```text
session-<id>/
  mount/           # mode 0700、新規・空。ここにだけマウント
  ciphertext.bin   # mode 0600、O_CREAT|O_EXCL。内容は固定長record列
  result.json      # 終了時に新規作成。鍵・ファイル名・argvは含めない
```

パスはsymlinkを拒否し、開いたdirectory FDに対する `openat` 等で作成する。
既存パスのchmod、unlink、truncateは行わない。期待するinode・owner・modeと実FDを照合する。
制御ファイルはmount外。FUSE操作の名前をホストパスへ連結してアクセスしない。

対象コマンドのcwdはmountのroot。環境を継承し、`VEIL_AMNESIA_DIR`だけを絶対マウントパスに設定する。
この値は秘密ではない。元cwdやHOME/TMPDIRを自動で上書きせず、元の平文をコピーしない。
マウントは `noexec,nodev,nosuid`。実行ファイルはホストの信頼するパスから起動する。
マウント内のスクリプトが必要なら、ホスト上のinterpreterから読む用途として別途確認する。

## 5. プロセス構成と所有

```text
呼出し元
  └─ supervisor（鍵なし、単一の制御event loop）
       ├─ worker（鍵、FUSE、暗号文FD、メモリ上のFS metadata）
       └─ workload（自分のプロセスグループを作るforeground command）
```

workerは自分自身の実行ファイルを非公開の内部モードで起動する。
supervisorとの制御はprivateなUnixStream socketpairで行い、workerのFD 0へ渡す。
鍵・平文はこの接続へ流さない。workerはstdinを利用者入力に使わずstdoutへ何も出さない。
workerの内部モードは正しいsocket FDと期待する親を確認できなければ拒否する。
公開socketや認証サービスを新設しない。同一UIDへの防御はこの接続の目的ではない。

supervisorは制御FDをworkloadへ継承しない。不要FDはCLOEXECとし、socketの余分な複製を閉じる。
EOFが親消失を表すようにする。子を生成するsupervisorのthreadは全体の終了まで生存する。

workerは制御loopとFUSE dispatch threadを持つ。単一のFS mutexが鍵と全FS状態を守る。
FUSE callbackは一度に一つだけ処理し、暗号化・復号・backend I/Oの間もmutexを保持する。
性能より、失効とI/Oの順序の明確さを優先する。async runtimeは初期版で導入しない。

workerはシグナルを処理する準備をした後、`PR_SET_PDEATHSIG=SIGTERM`を設定し、直後に
`getppid()`を期待する親PIDと照合する。設定前の親終了というraceはEOFと親再確認で扱う。
PDEATHSIGだけには依存しない。鍵はこの確認の後にworker内で生成する。
マウント時のFUSE helper起動は鍵生成より先に済ませる。workerは鍵生成後にfork/execしない。
アンマウントhelperが必要な場合も、鍵失効の後にだけ起動する。supervisorは鍵を受け取らない。
製品binaryのdev/release buildはpanic=abortとし、panic時に複雑なunwindやhelper起動を試みない。
panic表示は固定の秘密を含まないeventに限定する。abortはzeroize完了とは扱わない。
test profileのunwindを使う単体試験には合成keyだけを使い、実Linuxのprocess試験はabort設定のbinaryを起動する。

workloadは `PGID=PID` の新規グループで起動する。親消失時のSIGTERMとRLIMIT_CORE=0を設定する。
supervisorのsignalfd用にblockしたsignal maskは、workloadのexec前に解除する。
`pre_exec`相当で実行する処理はasync-signal-safeなsyscallに限定し、allocation・logging・lockを行わない。
setuid/setgid、capability付きexec、setsid/setpgidでの離脱、別daemonへの処理委譲は対象外。

## 6. 起動と制御プロトコル

制御はUTF-8 JSON Lines、protocol version 1。1 message最大4096 bytes、1行1 message。
長さ制限を超えるまで無制限に読まず、未知kind・未知field・版不一致・不正順序は致命的エラー。
serdeによるtagged enumを想定し、文字列連結による独自JSON parserは作らない。

| 方向 | message | 意味 |
| --- | --- | --- |
| worker→supervisor | `mounted` | マウント処理が返った。まだworkloadを起動しない |
| worker→supervisor | `ready` | FUSE init完了、鍵・ストア準備完了 |
| supervisor→worker | `revoke` + reason | 新しいI/Oを止め、鍵と管理平文bufferを破棄する要求 |
| worker→supervisor | `revoked` | mutex下で鍵/cipherを破棄し、新しい平文replyが不可能な状態を確認 |
| worker→supervisor | `stopped` | 所有マウントの通常アンマウントとFUSE thread終了を確認 |
| worker→supervisor | `failed` + code | 秘密を含まない固定codeによる障害通知 |

起動順序は以下。

1. supervisorが引数・環境・所有pathを検査し、新規セッションとsocketpairを作る。
2. workerを起動。親の確認、dump抑止、空の鍵領域の確保・lock、ストア作成を行う。まだ鍵を生成しない。
3. workerがFUSEをマウントし `mounted` を返す。supervisorはrootのstatでinitを促す。
4. initとhelperの終了後、workerが鍵を生成しReadyへ移る。`ready` と、supervisorによる
   `/proc/self/mountinfo` の一致を両方確認する。
5. mount ID、期待するFUSE subtype/fsname、正規のmount pathを保持してworkloadを起動する。

worker初期化中に失敗したらworkloadは起動しない。既に生成した鍵は失効し、作ったpathは残す。
socket切断・message書込み失敗は通常終了ではなく失効のtriggerになる。
readyはマウントが見えることだけでなく、失効制御を受け付ける状態を意味する。

## 7. 状態遷移と停止順序

supervisor：`Checking → Starting → Running → Stopping → Finished`。
各状態から内部障害時はStoppingへ移り、完了確認できなければ `Failed/Unknown` で終了する。
workload開始前の失敗と、開始後の障害を結果で区別する。

worker：`Preparing → Mounted → Ready → Revoking → Revoked → Stopped`。
鍵を使うcallbackはReadyだけで許可。Preparing/Mountedでは利用者I/Oを受け付けない。
Ready以前のroot lookup/getattr等、initに必要な秘密を含まない照会だけは許可する。

失効triggerは、対象leaderの終了、supervisorのSIGINT/SIGTERM、制御EOF、worker内の致命的障害。
対象leaderの終了を検知したら、子グループの終了待ちより先に失効要求を送る。

1. workerがFS mutexを取得する。先行するcallbackは完了するかI/Oエラーになる。
2. 状態をRevokingへ変え、鍵、cipher、所有する平文scratch bufferを破棄・zeroizeする。
3. メモリ上のファイル名・block mapも解放し、Revokedへ移る。名前やallocatorの全コピー消去は保証しない。
4. `revoked`を返す。この時点以降に新たな平文replyを発行しない。
5. supervisorが所有workloadグループへTERM、猶予後に必要ならKILLを送る。
6. workerが所有mount IDを照合し通常アンマウント、FUSE thread終了、FD closeを行い `stopped`を返す。
7. supervisorがworkerの終了とmount ID不在を照合し、対象leaderをreapして結果を新規保存する。

先行callbackが既にkernelへ渡したreplyや、workloadが既に持つ平文は取り消せない。
失効通知はRAM全体の消去証明でも、利用者が得た平文の撤回でもない。
「対象終了と同時」「数µsで完了」という時間保証は設けない。

期限の初期案は起動10秒、失効応答5秒、workload TERM猶予2秒、通常アンマウント5秒、
worker終了待ち5秒。いずれも誤った無限待ちを避ける運用値であり、性能の合格値ではない。
設定値は構造化してtest clockから注入できるようにする。期限を超えた処理を成功へ変更しない。

失効応答が来なければ、所有しているworkerをpidfdでKILLし、残る対象グループも停止する。
KILL後もzeroize確認は `unconfirmed`。worker終了とmount不在は独立に観測する。
D状態などで終了しない場合は `unknown` のまま期限内に待機を打ち切る。
lazy/force unmount、system-wide kill、OS設定変更で成功に見せない。

worker自身のSIGKILLは、kernelによるメモリ解放とFUSE切断が起こり得るが、
workerのzeroizeや通常アンマウント完了を保証しない。supervisorは失敗として報告する。
supervisor自身のSIGKILLでは、EOF/PDEATHSIGを受けたworkerが独立して失効・停止を試みる。
workloadがTERMを無視する場合の終了保証はなく、親不在時の完全な回収も初期保証に含めない。

対象leaderはpidfdで監視し、終了検知は `waitid(P_PIDFD, ..., WEXITED|WNOWAIT)` を使う。
グループへの最後のsignalまでleaderをreapしないことで、元のPID/PGIDの再利用を避ける。
その後に所有Childを一度だけwaitする。workerもpidfdを保持する。任意PIDへattachしない。
初期化失敗でpidfdを取得できなければ、reap前の所有Childだけを止め、起動を失敗させる。
離脱した子孫の完全追跡は行わない。cgroup対応を暗黙に追加しない。

## 8. 鍵と暗号形式

### 8.1 鍵の所有

鍵は256bit。OS CSPRNGでworkerの専用領域へ直接生成する。乱数失敗は起動失敗。
master keyの入力・パスワード・wrapped key・永続鍵ファイル・復旧用exportは設けない。

専用領域は匿名mmapしたページを使い、mlockとMADV_DONTDUMPを要求する。
mlock等に失敗したら鍵を使わず起動失敗。mmap・mlock・zeroize・munlock・munmapの順序を
一つの所有型へ閉じ、Dropでも保有している領域をzeroizeする。鍵のDebug/Clone/Serializeは禁止。
pageの所有とRAIIの詳細は小さなunsafeモジュールに限定し、対応検証を付ける。

cipherはcallback中だけ生成し、workerのFS mutexの外へ出さず、使用後に破棄する。
採用版のzeroize featureとcipherのDrop実装をM0で確認する。
cipher内部・stack spill等のコピーをmlock済みmaster領域だけで防いだとは主張しない。
swapなし・dump抑止はこのためにも必要。鍵全コピーの物理消去は保証しない。

### 8.2 固定値とmetadata

以下は初期形式の設計値であり、性能測定の結果ではない。

| 項目 | 値・型 |
| --- | --- |
| AEAD | XChaCha20-Poly1305、256bit key、192bit nonce、128bit tag |
| 平文block | 4096 bytes。最終blockも0でpadding |
| nonce | セッションごとの乱数prefix 16 bytes + record counter u64 big endian |
| counter | 0から単調増加。使用予約時に加算。枯渇時は暗号化前に失敗 |
| record | counter 8 bytes + ciphertext 4096 bytes + tag 16 bytes = 4120 bytes |
| session ID | 鍵とは独立の乱数16 bytes。秘密ではない |
| AAD | ASCII `VAM1` 4 bytes + session ID 16 + inode u64 BE + logical block index u64 BE。計36 bytes |
| inode | root=1、他は2から単調増加のu64。セッション内で再利用しない |

メタデータはRAMだけに置く。inodeには種類、mode、uid/gid、size、時刻、親/名前、
ディレクトリエントリ、open/lookup参照、logical block→`{record_offset, expected_counter}`を持つ。
鍵は全ファイルで共有するがcounterもセッション全体で一つ。単一mutexの下で予約する。
セッションを再開しないため、counterの永続化や再起動後の再利用は行わない。

実装で使う概念型は `SessionId / InodeId / BlockIndex / RecordCounter / RecordRef / FileHandle`。
生のu64を混在させずnewtypeで識別する。FS stateは `Ready(KeyOwner, Nodes, Store) / Revoked / Failed`。
共有鍵の参照をstate外へ返さない。返却するのは暗号化済みrecordか、管理されたreply bufferだけ。

### 8.3 書込み

1. inode・handle・access・offset・上限を検査し、影響するblock数をchecked演算で求める。
2. 完了に必要なrecordの容量を全件予約する。容量不足ならENOSPC、metadataは変更しない。
3. 部分blockは現行recordを復号。穴は0。変更したblockを4096 bytesのscratchへ作る。
4. recordごとに新counterを予約し、nonceとAADで認証付き暗号化する。
5. store末尾へ全recordをwrite_all。すべて成功した後、block map・size・時刻をまとめて更新する。
6. reply後に所有scratchをzeroizeする。失敗時も所有bufferを破棄する。

一つのwrite要求は全件受理かエラーとし、途中までの成功として返さない。
物理的には途中recordが残り得るが、metadataを公開しない。backend I/Oの途中失敗は
セッションをFailedにし失効へ移る。counter・offsetを巻き戻して再利用しない。
OS I/O停止でmutexが返らない場合は停止期限と未確認扱いに従う。

### 8.4 読込み、穴、切詰め

readはEOFまでを返す。block未割当の範囲は0。recordは固定長を読み、expected_counterとの
一致とAEAD認証を確認する。短いrecord・counter不一致・認証失敗はEIOかつFailed→失効。
正しいciphertextへ差し替えるrollbackも、古いcounterとRAM上のexpected_counterの不一致で拒否する。
同じrecordの複製は新しい平文を作らず、元のrecordを受理するだけ。

truncate縮小時は、残す最終部分blockの末尾を0にして新recordへ暗号化してからsizeとmapを更新する。
切り捨てblockの参照はRAMから外す。再拡張した領域は0となり、以前の内容を露出しない。
拡張だけなら穴として扱う。サイズ加算とsessionのlogical bytes上限を検査する。
旧recordはディスクに残す。GC、再利用、圧縮、バックエンドのtruncateは行わない。

fsyncはbackendのsync_dataに失敗すればEIOかつ失効。成功は「その時点の暗号文のsync」だけであり、
再起動後のファイル復旧を意味しない。metadataはRAM限定なのでcrash後の復旧は設計しない。

## 9. FUSEの限定契約

採用候補はfuser 0.18.0の同期Filesystem。正確な依存固定とAPI mappingはM0で行う。
0.17以前の例のsignature・型名をそのままコピーしない。以下はcallbackの意味の契約。

mount optionはowner UID限定、`default_permissions,noexec,nodev,nosuid`とセッション識別子。
`allow_other / allow_root / auto_unmount / writeback_cache / passthrough`を有効化しない。
open/createは `FOPEN_DIRECT_IO` 相当を返し、keep-cacheを使わない。attribute/entry TTLは0。
read/writeの最大要求は64KiBを初期上限とし、大きな要求はkernelと上限を交渉する。
交渉できない場合は分割契約を勝手に仮定せず起動失敗とする。
mmapとwritebackを受理しないことを実マウントで確認する。

| 操作 | 契約 |
| --- | --- |
| init/destroy | 必要capabilityを検査。destroyも失効を呼ぶが、destroyだけに依存しない |
| lookup/getattr | 名前・inodeをRAMから検索。存在しなければENOENT |
| mkdir/create | directoryまたは通常fileのみ。原子的に名前を登録。既存ならEEXIST |
| open/read/write | access flag、handle、offsetを検査。append位置はmutex下で決める。O_TRUNCはtruncate契約に従う |
| opendir/readdir/releasedir | `.`/`..`とbyte順のentry。opendir時のsnapshotとcookieで反復し、途中の変更で無限循環しない |
| setattr | size、所有者bit内のmode、atime/mtimeだけ。uid/gid変更は同じ値のno-op以外EPERM。未対応fieldは変更前に拒否 |
| unlink/rmdir | 名前をRAMから外す。非空directoryはENOTEMPTY。backendは削除しない |
| rename | 同一mount内のfile/directory。置換とNOREPLACEを扱う。型違い・非空directory・循環を拒否。EXCHANGE/WHITEOUTはEOPNOTSUPP |
| flush/fsync | flushを秘密の保存処理に使わない。fsync失敗はEIOと失効。releaseはfsyncの代用ではない |
| release/forget | 参照数を安全に減らす。失効後も後片付けの要求には応答。lookupとopen参照を混同しない |
| statfs/access | 実効quotaとowner権限を返す。rootfsの空き容量を無制限の容量として表示しない |
| hardlink/symlink/mknod/xattr/lock/ioctl/fallocate/copy_file_range等 | 対象外。適切なEOPNOTSUPP/ENOSYSを明示。kernel fallbackの結果も受入で確認 |

名前はUTF-8に限定せずLinuxのbyte列を扱う。空、NUL、`/`、作成時の`.`/`..`を拒否し、
NAME_MAX=255 bytes。名前を診断へ出さない。通常fileはowner read/write以内、directoryはowner rwx以内。
初期modeは0600/0700と要求modeの積。umaskは二重適用しない。fileに実行bitは付けない。

open後にunlink/renameで置換されたinodeは、既存handleから読み書きできる。
最初はinodeをセッション中に再利用せず、削除inodeも参照と最小情報を終端まで保持する。
これは単純化の選択であり、作成を繰り返す処理はinode上限へ達する。
renameは一つのmutexで旧・新の親とentryを更新し、途中状態を見せない。

Revoked/Failedでは新しい内容・名前・属性を要求する操作はEIO。
release、forget、destroy等の資源解放callbackだけは継続して処理する。
返却済みhandleがあることを理由に、失効を延期しない。

## 10. 資源上限・エラー

設定値は最初の用途を確認してM0で見直せるが、変更理由を記録する。

| 資源 | 初期契約 |
| --- | --- |
| ciphertext bytes | CLIで必須指定。追記済み・失敗途中のrecordも消費に算入 |
| logical bytes合計 | ciphertext上限以下。sparseな巨大fileでも無制限にsizeを増やさない |
| 作成inode合計 | rootを除き1024。unlink後も枠を再利用しない |
| 同時file/directory handle | 合計1024。超過はEMFILE |
| record counter | u64。枯渇は暗号化前にEOVERFLOWと失効 |
| request data | 64KiB。per-request scratchとmetadataも上限から導出 |
| control message | 4096 bytes。超過はprotocol failureと失効 |

上限は安全な停止と試作の複雑さを抑えるための設計値。性能や市場適合性の証拠ではない。
quota不足・inode/handle不足・不正な利用者入力は通常エラーとし、正常なsessionは継続可能。
認証失敗・backend I/O障害・mutex poison・内部不変条件違反は致命的で、継続しない。
host OOMを完全に防ぐとは主張しない。metadataが上限内でもallocateに失敗すれば異常終了として扱う。

## 11. 結果・終了コード・残留物

通常の終了は、workerのrevoked/stopped、worker終了、所有mount ID不在を確認した場合だけ。
workloadの終了結果と、鍵・マウントの後処理の結果を独立して保持する。

| 条件 | CLI終了コード |
| --- | --- |
| help/version、doctor適合、workload成功かつ後処理成功 | 0 |
| 引数不正 | 2 |
| 環境不適合・起動失敗・内部障害・後処理不明 | 125 |
| programが存在しない／実行不可、後処理成功 | 127／126 |
| workloadが通常終了し、後処理成功 | そのexit codeを引継ぐ |
| workloadがsignal終了し、後処理成功 | 128+signal番号 |
| supervisorがSIGINT／SIGTERMを受け、後処理成功 | 130／143 |

125/126/127/130/143はworkload自身も返せるので、数値だけでは原因を一意に決められない。
`result.json`とstderrの最終summaryで区別する。内部障害・後処理不明は常に125が優先。
stdoutはworkload専用。supervisorの診断はstderrへ固定event codeだけを出す。

result schema 1のfield：`session_id, outcome, reason, workload_started, child_exit,
key_revocation, worker_exit, mount_absent, ciphertext_bytes, cleanup, exit_code`。
key_revocationは `not_created / confirmed / unconfirmed`、mount_absent等の観測は
`true / false / null`で未確認を区別する。cleanupは常に `retained`。
child_exitは `exit(code) / signal(number) / not_started / unknown`をtagged表現で保存する。
reasonは固定enum、例外のDebug表示・raw errno由来のパス付き文章を丸ごと保存しない。

resultは新規作成しsyncする。保存失敗は125、stderrへ `result_write_failed`を出す。
supervisorがSIGKILLされた場合はresult不在になり得る。不在を成功と解釈しない。
鍵、平文、ファイル名一覧、argv、環境変数は結果へ含めない。

初期版に自動削除コマンドはない。暗号文と空のmount directoryは残し、必要な削除は対象を
確認した別操作とする。virtual unlinkはRAM内の名前を外すだけで、ホストのunlinkではない。
アンマウント失敗時には残留pathを利用者へ示すが、勝手に他のmountを解除しない。
依存のDropによるunmount再試行も含め、mount IDが変わった後に別mountを操作しないことをM0/M3で確認する。
所有ID不一致の経路では自動unmountを抑止してFUSE FDの切断を優先し、結果を失敗にする。

## 12. 実装境界

予定するmoduleは `cli / preflight / supervisor / control / worker / fs / store / crypto /
locked_key / linux / report`。最初は一つのCargo packageで、workspace分割やplugin抽象化を作らない。
単体試験はCLIプロセス・FUSEなしでcoreを呼べる形にする。
syscall・時計・乱数・store I/Oの注入点だけを、異常系検証に必要な範囲で用意する。
製品CLIに鍵dump、任意nonce、故障注入、preflight無効化のoptionを追加しない。

本設計の制約で自用ジョブが成立しなければM0/M4で判断する。
汎用POSIX、全アプリ対応、即時回収、商用セキュリティ保証へ説明だけを拡張しない。

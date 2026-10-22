# veil-amnesia 検証・受入計画

状態：計画のみ。以下の試験はまだ実施していない。
[詳細設計](DESIGN.md)のR01〜R12を検証する。試験数を品質の証明にしない。

## 1. 実行前の条件

- 実装開始と対象段階の作業上限が合意され、M0の環境・版が固定されている。
- 一つの専用Linux環境を使用する。初期候補は64bit・Linux 6.6以降。
- 合成データだけを使う。ホストの既存ファイル・他人のprocess・mountを試験対象にしない。
- swapとcore条件が不適合なら、拒否試験の成功として記録し、設定を自動変更しない。
- 環境構築、sudo、VM起動、マウント、試験用process停止は、実行を許可された環境・対象内だけで行う。
- 残留物の自動削除は行わない。必要な削除は対象・影響・復旧可否を示して別途確認する。

## 2. 要件と検証の対応

| 要件 | 主な検証 | 段階 |
| --- | --- | --- |
| R01 | V01〜V03、V15 | M0/M3 |
| R02 | V04、V05、V20 | M1/M3 |
| R03 | V06、V07 | M1/M2 |
| R04 | V08 | M1 |
| R05 | V09〜V14 | M1/M2 |
| R06 | V15 | M3 |
| R07 | V16〜V18、V21 | M3 |
| R08 | V18〜V22 | M3 |
| R09 | V02、V03、V19、V22 | M0/M3 |
| R10 | V05、V23 | M1/M4 |
| R11 | V07、V08、V13、V14、V21 | M1/M3 |
| R12 | V24 | M4 |

## 3. 試験ケース

### V01：引数と範囲の拒否

空program、`--`なし、未知/重複option、0/負値/overflow/1 record未満のquota、相対state-dir、
任意PID attachの指定を与える。入力不正は2、workload未起動、既存path不変となること。
preflight失敗は125として引数不正と区別する。失敗した段階以降の操作を行わない。

### V02：所有パスの保全

symlink、mode不適合、別UID所有、通常fileへの置換、既存session名への衝突を試験fixtureで用意する。
作成・open時のFD検査も確認する。既存fileのhash・mode・inodeを前後比較し、変更していないこと。
symlink先をtruncate/chmodしない。実ユーザーのassetをfixtureとして流用しない。

### V03：環境不適合

root、swap有効、pipe型core_pattern、FUSE device/helper不在、kernel/API不適合、state-dir不適合を
注入した単体試験で拒否する。実Linuxではアクセス可能な不適合条件だけを読取り確認する。
不適合を作るためにホスト設定を変更しない。doctor成功後のrun側再検査も確認する。
doctorがマウント・session作成を行わないことを照合する。

### V04：鍵の所有と失効

worker内の専用pageにテスト用keyを生成し、失効直後・unmap前の所有領域が0であることを確認する。
乱数失敗、mlock/MADV_DONTDUMP失敗で対象処理が起動しないことも確認する。
test-only観測は製品CLIや通常ログに入れない。テストkeyを実データと共有しない。
この結果をstack/register/kernel全体の消去確認とは扱わない。
FUSE helperの起動が鍵生成前、unmount helperが失効後であることも順序として検査する。
製品binaryがpanic=abortで、合成keyの単体試験と実Linuxのprocess試験のbuild条件を区別していることを確認する。

### V05：秘密を通さない制御と診断

合成canaryをkey・内容・filename・argv・envへそれぞれ与え、製品生成のprotocol、summary、
result、ログへ含まれないことを確認する。argvを出す外部ログや対象処理自身の出力は別経路として記録する。
エラーをDebugで丸ごと表示していないかsourceも点検する。canary不検出は完全な非残留証明ではない。

### V06：暗号文だけのbackend

既知の合成内容でwrite/readを行い内容一致を確認。backendの長さ、record境界、tag付き形式を解析する。
backend内でcanaryを検索し、設計にない平文file・鍵file・名前一覧が作られていないことを照合する。
暗号文がランダムに見えることだけでは暗号化の証明にしない。AEAD呼出しと復号試験も確認する。

### V07：改ざんとI/O障害

ciphertext/tag/counterを変更、別inode/blockのrecordを差替え、同じblockの古いrecordを再生、
recordを短くする。認証/counter検査でEIO、Failed→失効となり、平文を返さないこと。
storeのread/write/sync障害はI/O注入層で再現する。途中write後にmap・sizeを公開しないこと、
そのsessionを継続しないことを確認。実ディスク故障を作る必要はない。

### V08：nonceと追記上限

複数file・同一block上書き・truncateで新recordを作り、同じkeyでcounterが重複しないこと。
write失敗後にcounterとoffsetを再利用しないこと。境界値をtest-onlyで注入し、counter枯渇前に止まること。
quotaをrecordの整数倍と端数ありに設定し、切下げとENOSPCを確認する。
上限直前のwriteは受理、越えるwriteはmetadata不変。GCで容量を空けたことにしない。

### V09：blockの境界と参照モデル

0/1/4095/4096/4097 bytes、block跨ぎ、非整列offset、EOF、穴、重なった書込みを扱う。
単純なメモリ上のbyte配列モデルと内容・size・エラーを比較する。
固定seedで作った操作列も利用し、失敗時はseedと操作種別だけを残す。実秘密は含めない。

### V10：truncateと再拡張

block途中・境界・0へ縮小して再拡張し、切り捨てた内容が復活せず0となること。
縮小時の末尾再暗号化がquota不足なら旧内容とsizeが維持されること。
EOFを越えるread、不正offset、logical bytes上限と算術overflowも確認する。

### V11：名前、directory、rename

日本語、非UTF-8、255 bytes、256 bytes、禁止文字を扱う。階層、readdir cookie/snapshot、
置換rename、NOREPLACE、型違い、非空directory、循環renameを確認する。
元/先directoryが途中状態にならず、名前をhost pathへ変換していないことを点検する。

### V12：open済みunlinkと権限

open→unlink→同じhandleでread/write→releaseを試し、名前は消えてもhandleの内容は維持されること。
rename置換前のhandleも同様に確認する。inode/handleの混同・underflow・再利用がないこと。
file/directoryのmode、readonly handle、chown拒否、同UID以外のアクセス制限を確認する。
rootや同一UIDの攻撃者への防御成功とは扱わない。

### V13：未対応操作とcache

symlink、hardlink、mmap、lock、xattr等を実マウントで試し、対応しない機能の結果を記録する。
kernel fallbackが起きる操作は最終的な振る舞いまで確認し、unsupportedのreplyだけを成功証拠にしない。
direct I/O、TTL、writeback/passthrough無効、mount optionを実際の起動で照合する。
原理上すべての平文cacheが消えたとは主張しない。

### V14：資源の上限

inode/handle/quota/logical bytes、control message長、requestサイズの境界を確認する。
削除後もinode枠と追記容量を再利用しない契約を確認する。
利用者入力エラーは継続可能、内部不変条件/I/O障害は失効という区別を検証する。
host OOM耐性の実証として扱わない。

### V15：起動の順序

worker起動、mounted、init、ready、mountinfo一致を段階ごとに遅延/失敗させる。
その全条件を満たすまでworkload側の開始markerが作られないこと。
initを促すroot statとの待ち合わせでdeadlockしないこと。
起動失敗後は所有workerの終了・mountの状態・残留pathを分けて確認する。

### V16：正常終了と終了コード

合成jobを0/1/125/126/127等で終了させる。後処理が成功した場合にchild結果を保持し、
コードが衝突してもresultのreasonで区別できること。ready前のprogram不在/実行不可も区別する。
確認順序はrevoked、stopped、worker終了、mount ID不在。最終resultの新規保存も確認する。

### V17：対象処理の強制終了と利用者停止

fixtureの対象leaderをSIGKILL、supervisorへSIGINT/SIGTERMを送る。
leader終了を検知したら、子グループの猶予待ちより先に失効を要求すること。
対象group以外の対照processが生存すること。pidfdを使い、reap前に最後のgroup signalを送ること。
CLI終了コードとkey_revocationの観測は別に確認する。

### V18：管理側の強制終了

workerをSIGKILLした場合はkey_revocation=unconfirmed、CLI=125。
supervisorをSIGKILLした場合はworkerがEOF/PDEATHSIGで失効を試みることを外部harnessで観測する。
parent設定前/後の終了も再現し、親確認のraceを検証する。supervisor不在時はresultがない場合を許容する。
どちらも「zeroizeが必ず動いた」「全子孫が消えた」とは報告しない。

### V19：子グループとPIDの所有

同じgroupに留まる協調的な子、TERMを無視する子、groupから離れる子をfixtureで区別する。
契約内の停止、契約外の残留、観測不能を分ける。離脱を完全回収できたという合格基準にしない。
未知のPID/PGIDへsignalを送らないこと、waitid(WNOWAIT)からreapまでの順序を検査する。

### V20：制御接続の異常

EOF、途中message、不正JSON、未知field/版/kind、不正順序、上限超過、write failureを注入する。
readyやrevokedと誤認せず、失効へ移ること。workloadへ制御FDが漏れてEOFを遅らせないこと。

### V21：競合と期限超過

先行read/writeがmutexを保持した状態で失効を要求し、先行replyとrevokedの順序を記録する。
revoked以後に新規の平文replyがないこと。処理が返らない場合は時計・I/O注入で期限を越え、
kill要求と終了確認を区別する。未確認は125。D状態を人工的にホストで作る必要はない。

### V22：アンマウント失敗と別mount保全

通常unmountの失敗、mountinfo読取り失敗、元のmount不在、IDの違うmountへの置換を注入する。
別mountへunmountせず、fuser handleのDrop再試行経路も点検する。
失敗時はmount_absent=false/nullを保持し、lazy/force unmountで成功にしない。
実マウントの故障試験は所有fixtureだけを使い、他のmountを置換しない。

### V23：結果保存と残留物

result.jsonのcreate/sync失敗は125。既存同名fileを上書きせず、エラーを報告する。
成功/失敗どちらも暗号文・directoryを自動削除しないこと、鍵を含む復旧fileがないことを確認する。
run後の残留物一覧と、対象外の保存先を記録する。

### V24：自用ジョブと利用判断

まず合成CSVをmount内で生成し、選んだ処理で変換・内容照合する。入力・中間・出力の経路を図示する。
初期ジョブはdaemon化、mmap、symlink等に依存しないものを選ぶ。
本人の実用ジョブへ進む場合は、データと操作が許可された範囲を確認する。
起動手順、操作負担、失敗時の分かりやすさ、もう一度使う理由を記録する。
比較をするなら同じ環境・入力・処理で既存手段と比較し、無測定の高速性を主張しない。

## 4. 証拠の形式と主張の限界

実行ごとに別の保存先へ、commit、dirty状態、OS/kernel/CPU、toolchain/lock情報、
fixture ID、実行したcase、期待と実際、終了コード、観測した状態、未実施理由を記録する。
製品resultと外部harnessの観測を分け、対象が止まって自分で結果を保存できない場合も扱う。
機密内容・実key・利用者argvを証拠へ混入させない。

各caseは `passed / failed / not_run / unsupported_environment` を区別する。
aggregateは必要caseに未実施があれば段階全体を完了にしない。
一つの環境の成功を全OS、将来版、任意のアプリへ一般化しない。

ゼロ化の単体試験、canary検索、FUSEのread失敗、暗号文の復号不能な状態の観測は、
異なる証拠である。組み合わせても、ホスト上の全コピー不存在を数学的に証明したとは扱わない。
公開・実秘密の利用・第三者への配布の判断は、この検証計画の記載だけで承認されたことにしない。

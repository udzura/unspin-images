# unkernel での eBPF トレーシングの現状と展望

Step 7.5 までに、無改造の libbpf で BPF プログラムをロードし、ゲスト内の実際の I/O を観測して結果を受信できた。次に確かめたいのは、**イベントが 0 件のときに理由を説明できるか**、そして **同じプログラムが arm64 Linux でも同じ意味の値を返すか** の 2 点だ。

例として、Alpine 3.24.4 の BusyBox で 7 バイトの `/etc/alpine-release` を標準出力のパイプに送った。どちらも同じ内容を出力したが、[vfs-trace](../examples/vfs-trace/trace.c) の結果は異なった。

| ゲスト内のコマンド | `raw_tp/sys_enter` で別途確認した転送用 syscall | `vfs_read` / `vfs_write` の完了イベント |
| --- | --- | --- |
| `dd if=/etc/alpine-release bs=4 status=none` | read → write → read → write → read | 5 件。4 バイト、3 バイトの転送と EOF |
| `cat /etc/alpine-release` | sendfile が 2 回 | 0 件。今回の転送経路は両関数を通らない |

この違いはコマンドの実装と出力先に依存する。`dropped=0` が示すのは、トレーサー自身が数えた取りこぼしがなかったことまでだ。対象外の経路を通った I/O の件数は含まれない。

## Step 7.5 までに確認した範囲

[固定版の unkernel](../kernel/upstream.env) に [追加パッチ](../kernel/patches/series) と [eBPF 設定](../kernel/ebpf.config) を適用し、Linux 7.3.8 を 1 CPU の Wasm ゲストで動かした。ゲストのユーザー空間は arm64。検証時は `CONFIG_BPF_EVENTS` と `CONFIG_PERF_EVENTS` が無効で、libbpf は Alpine 版 1.5.1 を使用した。

| 用途 | 動作を確認した範囲 | 境界 |
| --- | --- | --- |
| [map と cgroup](../test/bpf-demo) | array map の共有、bpffs への pin、cgroup/connect4 の接続制御 | この結果から他の cgroup フックの対応は判断できない |
| [raw tracepoint](../test/raw_tp.c) | `sys_enter`、`sys_exit`、`sched_process_exec`、`sched_process_exit`、`inet_sock_set_state`、`block_rq_complete` | 固定の 6 種。ブロック I/O の完了時のタスクは発行元と異なることがある |
| [関数の入口と出口](../kernel/bpf/wasm_raw_tp.c) | `vfs_read`、`vfs_write`、`tcp_v4_connect` に Wasm 固有の raw_tp を各 2 種追加。合成した `wasm_fexit_*` は引数と戻り値を渡す | ビルド時に計装した呼び出しだけ。インライン化された呼び出しは対象外 |
| [kprobe.multi / kretprobe.multi](../test/kprobe_multi.c) | 同じ 3 関数を名前で指定し、cookie で識別。入口で引数、戻りで符号付きの戻り値を取得 | 戻り側で読めるのは x0 相当のみ。元の引数が必要なら入口で保存する |
| [probe read](../test/probe_read.c) | `bpf_probe_read_kernel()` と `bpf_probe_read_user()` で位置とバッファを取得 | 通常の `BPF_PROG_TYPE_TRACEPOINT` は libbpf の機能判定用にロードのみ対応。アタッチと実行は未対応 |
| [ringbuf](../test/ringbuf_libbpf.c) | output、reserve / submit / discard、query、mmap、consume、poll、満杯からの復帰 | 4、8、16、32、64 KiB。ゲストのカーネルからユーザー空間への送信に限定 |

[現在のサンプル](../examples/vfs-trace/trace.bpf.c) は 1 要素の array map を使い、コマンドのメインスレッドだけを追う。プレビューは明示的に有効にした場合に限り、戻り時点のユーザーバッファから実転送量と要求量の範囲で最大 32 バイトを読む。別スレッドがバッファを書き換えた場合は転送時の内容と異なり得る。

## 次の実験案

以下の番号は優先順の提案。まず現在のカーネルと既存の観測点を使う。Step 9 の比較は Step 8 の実装を待たずに始められる。

### Step 8　syscall と VFS の結果を照合する

1. `raw_tp/sys_enter` で対象 TID の syscall 番号と連番を保存する。`sys_exit` の `args[1]` は戻り値なので、番号は入口から引き継ぐ。最初は read、write、sendfile だけに絞る。
2. 同じ TID で進行中の syscall に VFS のイベントを関連付ける。対応する関数呼び出しは 0 回でも複数回でもよい。入口を観測できなかった戻りは独立して数える。
3. リングに空きがなくても集計できるよう、対象 syscall 数、VFS 到達数、予約失敗数を別の map に記録する。終了時にリングを読み切って送信成功数と受信数を照合する。個別の呼び出しについては syscall の完了イベントにも VFS 到達数を含め、完了イベント自体が欠けた場合は判定を保留する。

**完了条件**は、冒頭の 2 コマンドに加えて、同じ `-EBADF` を返す 2 種の write を区別できること。[既存の検査](../test/raw_tp.c) では無効な FD なら `vfs_write` に到達せず、読み取り専用 FD なら到達する。さらに受信を意図的に遅らせ、リング満杯で失ったイベントを「VFS に到達しなかった」と誤判定しないことを確かめる。

### Step 9　同じバイナリを arm64 Linux で動かす

[ビルドスクリプト](../script/build-ringbuf-libbpf) が生成する `vfs-trace` は BPF ELF と libbpf を含む。この実行ファイルと [検証用コマンド](../test/vfs-trace-workload.c) を、それぞれの SHA-256 が一致することを確認してから unkernel と通常の arm64 Linux で実行する。比較先では 2 関数の存在、kprobe.multi と ringbuf の対応、実行権限を先に確認する。

| 比較するもの | 判定方法 |
| --- | --- |
| ロード、アタッチ、実行、受信 | どこまで成功したかを個別に記録する。拒否された場合は errno と verifier または libbpf のログを残す |
| 操作の意味 | [既存の期待値](../test/vfs_trace.rb) に沿って read / write の順序、開始位置、要求量、戻り値、プレビューの長さと内容、終了コードを比較する |
| 環境による差 | TID の数値と所要時間は一致を求めない。カーネルの版、設定、実行権限、バイナリのハッシュを結果に添える |

**完了条件**は、両環境で 6 件の操作を同じテストで判定し、差があれば再現条件と失敗した段階を示せること。現時点で通っているのは unkernel 側。無改造の libbpf で受信できたことだけでは、任意の Linux 向け BPF ELF の互換性は判断できない。

### Step 10　複数スレッドと高頻度 I/O を扱う

- 対象プロセスを TGID で選び、進行中の呼び出しは `pid_tgid` をキーにした上限付きの hash map に分ける。まず map の作成・更新・削除をゲストで確認する。終了時は `sched_process_exit` でも残った状態を回収する。子孫プロセスの追跡は別の選択肢とする。
- 2 スレッドが異なる位置と長さで I/O を行うテストを作る。互いの引数と戻り値が混ざらないこと、スレッド終了後に古い状態を参照しないことを確認する。入れ子、map の登録失敗、ringbuf の予約失敗は別々に数える。
- 総転送量を固定してブロックサイズと ringbuf 容量を変え、低負荷と受信が追いつかない場合を比べる。受信を一時停止してリングを満杯にし、満杯の前に送ったイベントの順序と、空きができた後の送信再開を検査する。

**完了条件**は、通常負荷ではスレッド別の結果が期待値と一致し、過負荷では送信できなかった件数を理由別に説明できること。短いテストの欠落が 0 件でも、持続的に処理できる件数は別に測る。

## 観測対象を増やすときの判断

| 欲しい情報 | 最初に試す方法 | 必要な作業 |
| --- | --- | --- |
| TCP の接続先と接続結果 | 既存の `tcp_v4_connect` と `inet_sock_set_state` を使う | ローカルの接続成功・拒否で関数の戻りと状態遷移を別々に記録する。非同期の遷移を TID だけで結び付けない |
| 未登録の Linux イベント | カーネル内に既存の static tracepoint があるかを調べる | [登録表](../kernel/bpf/wasm_raw_tp.c) の `WASM_RAW_TRACEPOINTS` に項目を追加し、実際の発火、引数順、範囲外の拒否、解除をテストする |
| 特定関数の引数と戻り値 | 最適化後も独立した Wasm 関数が残るか調べる | `WASM_FUNCTIONS` と [変換対象](../script/wasm-probes.mjs) を更新し、型、[変換結果](../test/wasm-probes.mjs)、ゲストでの入口・出口を検査する |

新しい tracepoint や関数を登録するにはカーネルの再ビルドが必要になる。特に kprobe.multi の引数は、現在の `multi_valid_access()` が最大 4 個の 64 ビット値に制限し、アタッチ時には各関数の引数の数でも検査する。第 5 引数以降が必要なら、許可範囲と範囲外アクセスを拒否するテストも見直す。

データが足りない場合は helper の追加も候補になる。例えばコマンド名が必要なら、まず [許可する helper の一覧](../kernel/bpf/wasm_raw_tp.c) と固定版 Linux の実装を調べ、`bpf_get_current_comm()` の利用可否を確認する。追加時は正常系に加え、バッファ長の検査と、対象外のプログラム型に権限を広げていないこともテストする。

## 別途、成立条件を調べる機能

- **通常の kprobe と fentry / fexit** への対応には、アタッチ方法の検討が必要になる。`kprobe/` は perf event に依存する箇所を洗い出す。`fentry/` と `fexit/` は BTF に基づく型検査と Wasm 関数を経由する呼び出し方法を検討する。
- **BTF と CO-RE** については、固定カーネルに一致する型情報を生成できるか、libbpf がその情報で必要なフィールドのオフセットを解決できるかを、小さな構造体の読み取り例で検証する。Wasm 固有の型や配置を arm64 のユーザー空間から推測しない。
- **kfunc** は BPF からカーネル関数を呼ぶ機能。対象を 1 関数に絞り、BTF ID、許可するプログラム型への登録、verifier による引数検査、Wasm 上での呼び出し可否を順に調べる。登録外の呼び出しを拒否できることも検査する。

## 変更の効果をどう測るか

通常の検証では引き続き `CONFIG_BPF_EVENTS` と `CONFIG_PERF_EVENTS` を無効にする。機能追加ごとに、同じソース・ツールチェーン・入力で機能を無効にしたビルドと有効にしたビルドを比較する。有効時はリンクなし、集計だけ、ringbuf 送信あり、プレビューありを分ける。Wasm のサイズ、ゲスト起動時間、固定量の I/O にかかった時間、受信件数と欠落数を複数回記録する。起動時のコンパイルやキャッシュの条件もそろえる。

[カーネルのビルド](../README.md#macos-からビルドする) 後、arm64 の Lima ビルダーを起動した状態で、リポジトリのルートから現状の基準を再確認できる。

```sh
./script/lima-build --vfs-trace
node --test test/wasm-probes.mjs
./script/smoke --vfs-trace
```

ringbuf の満杯・破棄・通知を変更した場合は、[無改造の libbpf を使う追加試験](../README.md#無改造の-libbpf-151-でイベントを受信する) も行う。カーネルの設定を変更した場合は `dist/kernel.config` で `CONFIG_BPF_EVENTS` と `CONFIG_PERF_EVENTS` を確認し、意図せず有効になっていないことを記録する。

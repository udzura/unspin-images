# unspin-images

[unspin 0.3.0](https://github.com/udzura/unspin/releases/tag/v0.3.0) 用に eBPF と static Tracepoint を有効にした 1 CPU 版の Linux をビルドし、Homebrew の `unspin-vm` で Alpine を起動する実験。

[eBPF トレーシングの現状と展望](docs/ebpf-roadmap.md) に、Step 7.5 までの対応範囲、通常の arm64 Linux との比較方法、次の実験案をまとめた。

## Debian 起動用の共通ファイルを作る

```sh
./script/build-distro
ruby test/distro.rb
```

Ruby だけで `build/distro.cpio` を生成する。unspin はカーネルを準備するとき、
組み込み Alpine 用の `capath.cpio` と、外部のルートディスク用の `distro.cpio` から
一方を選び、配布版 initramfs の末尾に追加する。両方とも同じ newc 形式を使う。

- `/usr/local/sbin/kw-init` はルートの切り替え後も見える initramfs の BusyBox で PID 1 を起動する。
- `/etc/inittab` が共通の rc と net を実行し、コンソールとホストからのコマンド受付を維持する。
- `/usr/local/sbin/poweroff` は同じ BusyBox の poweroff を指す。

ディスクには動作する `/bin/sh`、一般ユーザー、`/usr/lib/kw-distro` と
`/usr/lib/kw-image` が必要。識別子を initramfs に入れても、上流の
[`/init`](https://github.com/pithings/unkernel/blob/8c60aa603a3e57e385b2abc7217702faf9a6cf81/guest/base/initramfs/init#L175-L187)
は OverlayFS を構成する前にディスクから識別子を読む。VM の起動試験は unspin 側で行う。

## Alpine の wget 用 CA ディレクトリを作る

```sh
./script/build-capath
ruby test/capath.rb
```

Ruby（OpenSSL 付き）、curl、tar を使う。初回はゲストと同じ Alpine 3.24.4 aarch64 の
minirootfs を取得し、SHA-256 を照合する。取得済みのアーカイブは `ALPINE_TARBALL` で指定できる。
ホストの信頼ストアは参照しない。

`build/capath.cpio` は unspin がカーネルの準備時に initramfs に追記する newc アーカイブ。
読み取り専用の `/kw/layer` に次のファイルを置く。

- `/usr/lib/unspin/certs/<hash>.<n>` に、元の CA バンドルの各証明書を OpenSSL の subject hash と同一ハッシュ内の連番で格納する。
- `/usr/local/bin/ssl_client` は BusyBox wget から呼ばれ、検証時に必要な CA だけを検索する設定で Alpine の `/usr/bin/ssl_client` を起動する。
  既存の `/etc/ssl/certs` も検索する。`SSL_CERT_FILE` または `SSL_CERT_DIR` を指定した場合や、
  有効な CA バンドルと読み取り専用の Alpine イメージ内のバンドルが一致しない場合は、設定を変更しない。

Alpine の更新時は `kernel/upstream.env` に対応する unkernel の `guest/distro/alpine/pins.sh` を確認し、
ゲストの `/etc/ssl/cert.pem` との一致と、unspin 側のアーカイブの SHA-256 を検証する。

## 配布版の Alpine で unspin-agent を試す

[unspin-agent](agent/README.md) は Spinel でコンパイルした AArch64 Linux 用のプログラム。一般ユーザーで `unspin-agent stats` を実行すると、ゲストの CPU、メモリ、プロセス数、通信量、ブロック I/O を JSON で 1 回出力する。`unspin-agent ports` はゲストで待ち受け中の IPv4 TCP アドレスとポートを一覧にする。どちらもカーネルの変更や外部ネットワークは不要。

[VM とイメージ](#ビルド済みのカーネルを試す)、Ruby と Prism、Zig、[Spinel](https://github.com/matz/spinel/tree/2fd3bb6c2de760604359e48ec71d78b7be4b95f2) を用意する。検証時は unspin 0.3.0 と同じリビジョンを使用した。ビルド済みの Spinel があれば、`SPINEL_DIR` に同じリビジョンの Git ソースツリー、`SPINEL_BIN` にコンパイラのパスを指定できる。既定値は `../../matz/spinel` とその中の `bin/spinel`。

```sh
./script/build-guest unspin-agent
./script/smoke --stock --agent
```

テストは一時 VM に `build/unspin-agent` を転送し、統計のサンプル 2 回分と、全アドレスおよびループバック限定の TCP 待ち受けを検証して停止する。自前のカーネルでも試す場合は `./script/smoke --agent` を使う。

## static Tracepoint で I/O を計測する

ビルド済みの `dist/unkernel.wasm` を使い、ゲスト内で [Ruby の棒グラフ](examples/io-view.rb) を表示する。初めて環境を用意する場合は下の「ビルドの準備」と「macOS からビルドする」を先に参照。以前のイメージを使っている場合は、[カーネルを再ビルド](#macos-からビルドする)してから新しい VM を起動する。

```sh
./script/smoke --io
```

[C テスト](test/io-check.c) が同じ FD での累積値と EOF を確認し、[デモ](test/io-demo) が 256 KiB の転送を 4 種類実行する。最後に 1 秒間の集計と、3 区間のうち 2 区間目だけに負荷をかける差分表示を検証する。VM が停止して `PASS` になれば成功。起動ログは `build/io.log`。`--io` のときだけ一時的な ext4 ディスクを `/data` にマウントし、停止後にディスクごと破棄する。通常の `unspin up` には影響しない。

### 自分で計測する

ホストで `./script/smoke --io --console` を実行する。Alpine のプロンプトが出たら、次のコマンドを試せる。終了は **Ctrl+]**。

```sh
sudo /tmp/io-demo             # 4 種類の転送を比較
sudo /tmp/io-view 3           # 3 秒間の合計を 1 回表示（1〜60 秒、既定 1 秒）
sudo /tmp/io-view --watch 3   # 1 秒ごとの差分を 3 回表示
sudo /tmp/io-view --watch     # Ctrl+C で止めるまで毎秒表示
```

`--watch` は 1 回だけデバイスを開き、毎秒、直前の累積値との差を表示する。最初の区間は open 時点のゼロから始まる。次は 2 区間目に 1 MiB を転送する例。手元では `read(2)` と `write(2)` がともに 0 → 1,048,576 → 0 → 0 B になった。

```sh
sudo sh -c '
  (sleep 1.4; dd if=/dev/zero of=/dev/null bs=4096 count=256 status=none) &
  /tmp/io-view --watch 4
  wait
'
```

### 同じ FD から累積値を取得する

[組み込みの C ドライバ](kernel/patches/0002-unspin-io.patch) は root 専用の `/dev/unspin-io` を開くたびに独立した計測を開始する。通常の `read` で 1 回分を読み切ると EOF になる。次の計測時に `lseek(fd, 0, SEEK_SET)`（Ruby の `io.rewind`）で先頭に戻すと、同じ FD から open 以来の累積値を再取得できる。カウンタはリセットされず、最後の参照を閉じたときにコールバックを解除する。

`io-view --watch` は `pread(2)` で毎回オフセット 0 を指定する。ファイル位置を変えずに読めて、計測用の読み込みが次の区間の `read(2)` に入らない。Ruby で生の値を 3 回読む例を示す。

```ruby
File.open("/dev/unspin-io", "r") do |io|
  3.times do
    sleep 1
    puts io.pread(4096, 0)
  end
end
```

任意のコマンドを挟む場合は、先にデバイスを開き、コマンドが終わってから同じファイル記述子を読む。次の例では 1 MiB を転送する。最後の行を `cat <&3` に変えると生のカウンタが見られる。

```sh
sudo sh -c '
  exec 3</dev/unspin-io
  dd if=/dev/zero of=/dev/null bs=4096 count=256 status=none
  /tmp/io-view - <&3
'
```

### グラフの読み方

棒の長さはグラフごとに最大値を基準にする。右端はその区間の合計バイト数。`--watch` ではブロックエラー件数も区間ごとの差分を表示する。

- `sys_exit` では成功した `read(2)` と `write(2)` の戻り値を加算する。端末やパイプ、ソケットも含む。`readv` や `mmap` は対象外。
- `block_rq_complete` では読み書きの完了バイト数を部分完了ごとに加算する。エラー通知は件数で表示する。
- どちらもゲスト全体が対象。他のプロセスやファイルシステムの処理も入り、ホストの物理ディスクの転送量とは異なる。

Linux 7.3.8+（`e00b3e2c4c17`）、Alpine 3.24.4、unspin 0.3.0 での実測例。全区間でブロックエラーは 0 件だった。

| 転送 | read(2) | write(2) | ブロック読み込み | ブロック書き込み |
| --- | ---: | ---: | ---: | ---: |
| `/dev/zero` → `/dev/null` | 256 KiB | 256 KiB | 0 | 0 |
| ext4 に書き込み、fsync | 256 KiB | 256 KiB | 0 | 288 KiB |
| 同じファイルを通常読み込み | 256 KiB | 256 KiB | 0 | 0 |
| 同じファイルを直接読み込み | 256 KiB | 256 KiB | 256 KiB | 0 |

書いた直後の通常読み込みではページキャッシュから取得できる。直接読み込み（`iflag=direct`）に切り替えるとブロック読み込みが見える。書き込みでは ext4 のメタデータなども含み得るため、288 KiB は固定の期待値にしていない。

### ビルドの準備

[VM とイメージの準備](#ビルド済みのカーネルを試す) に加えて、ホスト側には Ruby と Prism、Zig、ビルド済みの Spinel ソースツリーが必要。検証環境は Ruby 4.0.8、Zig 0.17.1、[Spinel 35e811f21](https://github.com/udzura/spinel/commit/35e811f21e312c457a22894a758c649163bd0492)。既定の `../../matz/spinel` に `HEAD` と一致する `bin/spinel` があればそのまま使える。別に用意する例を示す。

```sh
export PATH="$(brew --prefix ruby)/bin:$PATH"
export SPINEL_DIR="$PWD/build/spinel"
git clone https://github.com/udzura/spinel.git "$SPINEL_DIR"
git -C "$SPINEL_DIR" checkout --detach 35e811f21e312c457a22894a758c649163bd0492
make -C "$SPINEL_DIR" deps
make -C "$SPINEL_DIR" -j2 bin/spinel
```

初回の `--io` は [ビルドスクリプト](script/build-io-view) で Ruby を C に変換し、同じリビジョンのランタイムと静的リンクして AArch64 Linux 用の `build/io-view` を作る。ゲスト内に Ruby やコンパイラは不要。サンプルやスクリプトを更新すると再ビルドされる。Spinel 自体を切り替えた場合は `./script/build-io-view` を実行する。

## ビルド済みのカーネルを試す

```sh
./script/smoke --stock
./script/smoke
```

どちらも同じ [検査プログラム](test/bpf.c) を vsock で送り、ゲストの root で 1 要素の BPF array map を作成する。配布版は `ENOSYS` を期待する。自前ビルドではさらに [ゲスト内のテスト](test/bpf-demo) を実行する。

- macOS では Homebrew 版 unspin 0.3.0、Ruby 4.0、隣の `../unspin` で `spin vendor` 済みの wardite-unkernel 0.4.1（旧 0.4.0 も探索）を使う。別の場所を使う場合は `UNSPIN_VM_BIN` に VM 実行ファイル、`WARDITE_UNKERNEL_DIR` に wardite-unkernel のソースルートを指定する。
- 配布版の `unkernel.wasm` と `alpine.erofs` は `unspin prepare` で取得しておく。参照先は `${UNSPIN_HOME:-$HOME/.unspin}/images/` 以下。両ファイルの SHA-256 は [unspin 0.3.0 の値](https://github.com/udzura/unspin/blob/v0.3.0/lib/unspin/images.rb) で検査する。
- 両カーネルともテスト用の一時ディレクトリに WMIR を生成する。外部ネットワーク、永続ディスク、共有ディレクトリは無効。テスト終了時にはゲストを停止する。自動テストの起動ログは `build/stock.log` と `build/ebpf.log`。
- 通常の `unspin up` は引き続き配布版を使う。テストから既存プロジェクトや共有キャッシュへの書き込みは行わない。

### 対話モードで試す

ホストのターミナルで次を実行する。

```sh
./script/smoke --console
```

Alpine のプロンプトが出たら、ゲスト内で次を実行する。

```sh
sudo /tmp/bpf-demo
```

初期値が `0` の map に `42` を書き込む。対象ポートへの接続を 1 回拒否して `43`、続いて `raw_tp/sys_enter` で `write(2)` を 2 回数えて `45` になる。残りの 5 種の raw tracepoint と 3 関数の入口・出口は一時 map で検証する。3 関数には raw tracepoint と kprobe.multi の両方でアタッチする。繰り返し実行でき、毎回デモが作った pin と子 cgroup だけを削除する。bpffs はデモ自身がマウントした場合に限りアンマウントする。

**Ctrl+]** で一時 VM を停止し、ホストに戻る。ゲスト内の変更は残らない。配布版と比較する場合は `./script/smoke --stock --console` で起動し、`sudo /tmp/bpf-check` を実行する。配布版には `/tmp/bpf-demo` を転送しない。

### ゲストで map を共有し、接続拒否と write を数える

手順を個別に試すには、eBPF 版のゲスト内で bpffs をマウントし、`pin` で新しい map にパスを付ける。`read` と `write` は毎回 `BPF_OBJ_GET` で開き直し、キー 0 の符号なし 64 ビット値を読み書きする。引数なしの `/tmp/bpf-check` は従来どおり map の作成とクローズだけを確認する。

```sh
sudo mount -t bpf bpf /sys/fs/bpf
sudo /tmp/bpf-check pin /sys/fs/bpf/count
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 0
sudo /tmp/bpf-check write /sys/fs/bpf/count 42
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 42
sudo /tmp/bpf-check connect4 /sys/fs/bpf/count
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 43
sudo /tmp/bpf-check raw-tp /sys/fs/bpf/count
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 45
sudo rm /sys/fs/bpf/count
sudo umount /sys/fs/bpf
```

[`connect4`](test/connect4.c) は、検査用の子プロセスだけを専用の cgroup v2 に入れ、ゲストの `127.0.0.1` に TCP 待ち受けを 2 つ用意する。ゲストにコンパイラや libbpf を入れずに試せるよう、`struct bpf_insn` で組み立てた命令列を `BPF_PROG_LOAD` に渡す。

| 操作 | 対象ポート | 別ポート |
| --- | --- | --- |
| アタッチ前 | 接続成功 | — |
| `BPF_LINK_CREATE` で `cgroup/connect4` にアタッチ | `EPERM` で拒否し、map の値を 1 増加 | 接続成功 |
| `BPF_LINK_DETACH` で解除 | 接続成功 | — |

ポート番号は実行時に決まる。終了時に子 cgroup は削除される。ホストや他のゲストプロセスの通信には作用しない。

同じパスへの再登録は失敗し、既存の値は残る。pin を削除すると、そのパスでは取得できなくなる。

### raw tracepoint で観測できるイベント

[カーネルパッチ](kernel/patches/0003-wasm-bpf-raw-tracepoints.patch) と [対象の一覧](kernel/bpf/wasm_raw_tp.c) を使い、`CONFIG_WASM_BPF_RAW_TRACEPOINTS=y`、`CONFIG_BPF_EVENTS` 無効で次の 6 種を公開する。[ゲストの検査プログラム](test/raw_tp.c) は `BPF_PROG_TYPE_RAW_TRACEPOINT` でロードし、`BPF_RAW_TRACEPOINT_OPEN` には `raw_tp/` を除いた名前を渡す。

| 名前 | `args[0]` | `args[1]` | `args[2]` | ゲストでの検査 |
| --- | --- | --- | --- | --- |
| `sys_enter` | `pt_regs *` | syscall 番号 | — | 成功・失敗した write を各 1 回数え、read は除外 |
| `sys_exit` | `pt_regs *` | 戻り値 | — | 無効な FD への write で `-EBADF` を確認 |
| `sched_process_exec` | `task_struct *` | `old_pid` | `linux_binprm *` | 子プロセスが `/bin/true` を実行し、元の PID が一致 |
| `sched_process_exit` | `task_struct *` | `group_dead` | — | 同じ子の終了時に `group_dead == 1` |
| `inet_sock_set_state` | `const sock *` | 遷移前の状態 | 遷移後の状態 | ループバックで listen して `TCP_LISTEN` に遷移 |
| `block_rq_complete` | `request *` | 完了ステータス | 完了バイト数 | 読み取り専用の `/dev/wda` から `O_DIRECT` で 4 KiB 読み、成功した完了を確認 |

イベントはゲスト全体で発火する。ブロック I/O 以外は `bpf_get_current_pid_tgid()` の下位 32 ビットで対象スレッドに絞る。ブロック I/O は別のタスクで完了することもあるので、ゲスト全体で該当する完了が 1 回以上あることを検査する。

`raw-tp PATH` は `sys_enter` の write だけを PATH の map に加算する。他のイベントは一時 map の別々のキーを使う。`sys_enter` のリンクを閉じた後も `sys_exit` で戻り値を数えられ、両方を閉じるとカウントが止まる。`sys_exit` に syscall 番号は含まれない。番号と戻り値を対応付けるには、入口の番号を TID ごとに保存する。

コンテキストは読み取り専用。引数のポインタは値として渡される。下記の probe read と [ringbuf の 5 つの helper](#bpf-ringbuf-で-syscall-を受信する) に加えて使える helper は `bpf_map_lookup_elem`、`bpf_map_update_elem`、`bpf_map_delete_elem`、`bpf_get_current_pid_tgid`、`bpf_get_current_uid_gid`、`bpf_ktime_get_ns`。

ロード時には sleepable な raw tracepoint と tracepoint、書き込み可能な raw tracepoint、perf event プログラムを `EINVAL` で拒否する。一覧にない `sched_switch` へのアタッチは `ENOENT` で失敗する。各イベントの引数が N 個のとき、`args[N]` を読むプログラムはアタッチ時に `EINVAL` で拒否される。

### 既存の static tracepoint を追加する

1. 固定版 Linux の `include/trace/events/` で `TP_PROTO` と引数順を確認する。対象の tracepoint がカーネルに組み込まれ、実際に発火する構成か確認する。
2. [wasm_raw_tp.c](kernel/bpf/wasm_raw_tp.c) に必要なヘッダーを含め、`WASM_RAW_TRACEPOINTS(X)` に名前、宣言、BPF に渡す値の順で 1 項目を追加する。例えば `sys_exit` の定義は `X(sys_exit, TP_PROTO(struct pt_regs *regs, long ret), (unsigned long)regs, ret)`。ポインタは `unsigned long` に変換し、64 ビット未満の整数は元の幅の符号なし型にしてから渡す。
3. [raw_tp.c](test/raw_tp.c) の一覧と発火テストを追加し、`./script/lima-build` と `./script/smoke` を実行する。

一覧から各コールバックと登録表を生成する。コールバックの型、引数の個数、12 引数の上限をコンパイル時に検査する。値の順序や意味はゲストで検査する。既存の static tracepoint に対応する場合、個別の登録・解除処理やパッチの行数の編集は不要。対象の変更にはカーネルの再ビルドとゲストの再起動が必要になる。

### Wasm の関数入口と出口を観測する

ビルド時に次の 3 関数を計装する。ゲストからは `BPF_PROG_TYPE_RAW_TRACEPOINT` のプログラムをロードして、`BPF_RAW_TRACEPOINT_OPEN` に下記の名前を指定する。入口と出口のリンクは個別に開閉できる。引数は先頭から 64 ビットずつ並び、出口では同じ引数の後ろに符号付きの戻り値が 1 個付く。

| 入口 | 出口 | 入口・出口共通の引数 | 出口の戻り値 |
| --- | --- | --- | --- |
| `wasm_fentry_vfs_read` | `wasm_fexit_vfs_read` | `file, buf, count, pos` | `args[4]` |
| `wasm_fentry_vfs_write` | `wasm_fexit_vfs_write` | `file, buf, count, pos` | `args[4]` |
| `wasm_fentry_tcp_v4_connect` | `wasm_fexit_tcp_v4_connect` | `sk, addr, addr_len` | `args[3]` |

`./script/smoke` は [ゲスト内のテスト](test/raw_tp.c) で以下を検査する。

- パイプから 7 バイト要求して 1 バイトだけ返るとき、入口の `count` は 7、出口の戻り値は 1 になる。入口のリンクだけを閉じても出口は動く。
- 無効な FD への write は `vfs_write` に到達しない。読み取り専用の FD への write は `vfs_write` に到達し、`-EBADF` を返す。
- ループバックへの TCP 接続では、関数テーブルを介して呼ばれる `tcp_v4_connect` のアドレス長と戻り値 0 を検査する。リンクを閉じた後の再接続ではカウントが増えない。

この計装は unkernel 固有で、BTF を使う `fentry/` や `fexit/`、任意の命令位置へのアタッチには対応していない。観測できるのは独立した Wasm 関数を経由する呼び出しに限られる。インライン展開された呼び出しは対象外。実レジスタは取得できない。

#### kprobe.multi / kretprobe.multi でまとめて監視する

[限定互換パッチ](kernel/patches/0004-wasm-bpf-kprobe-multi.patch) は `CONFIG_WASM_BPF_KPROBE_MULTI=y` で上の 3 関数に対する `BPF_LINK_TYPE_KPROBE_MULTI` を有効にする。1 本のリンクに 1〜3 個の異なる関数名を指定できる。入口と戻りを両方観測する場合はリンクを 2 本作る。戻り側は関数を抜ける時点で有効なリンクに通知するため、入口と戻りの対応付けは行わない。

- `BPF_PROG_LOAD` に `BPF_PROG_TYPE_KPROBE` と `expected_attach_type = BPF_TRACE_KPROBE_MULTI` を指定する。
- `BPF_LINK_CREATE` には `attach_type = BPF_TRACE_KPROBE_MULTI`、`target_fd = 0`、`flags = 0` を指定する。`kprobe_multi.syms` は関数名へのポインタの配列、`cnt` はその要素数。`kprobe_multi.flags` は入口なら 0、戻りなら `BPF_F_KPROBE_MULTI_RETURN`。
- `kprobe_multi.cookies` に関数名と同じ順で 64 ビット値を渡すと、プログラム内の `bpf_get_attach_cookie(ctx)` で対象を識別できる。省略時は 0。他の helper は raw tracepoint と共通。
- 最後のリンク参照を閉じると、そのリンクに登録した全関数が解除される。`BPF_LINK_DETACH` は未対応。

libbpf 1.5.1 でも、Clang でコンパイルした `SEC("kprobe.multi")` と `SEC("kretprobe.multi")` をロードし、関数名を明示して動作を確認した。次はロード済みの入口プログラム `prog` を 2 関数にアタッチする例。戻り用のプログラムには `opts.retprobe = true` を指定する。

```c
const char *syms[] = { "vfs_read", "vfs_write" };
__u64 cookies[] = { 1, 2 };
LIBBPF_OPTS(bpf_kprobe_multi_opts, opts,
    .syms = syms, .cnt = 2, .cookies = cookies);
struct bpf_link *link = bpf_program__attach_kprobe_multi_opts(prog, NULL, &opts);
```

arm64 の `PT_REGS_PARMn(ctx)` と `PT_REGS_RC(ctx)` に対応する位置にラッパーの値を並べる。読み取れるのは 8 バイト境界の 64 ビット値だけ。入口は `vfs_read` と `vfs_write` が x0〜x3、`tcp_v4_connect` が x0〜x2。戻りは全関数で x0 のみ。例えば x3 を読むプログラムに `tcp_v4_connect` を含めると、リンク全体の作成に失敗する。

通常の `kprobe/`、アドレス指定、ワイルドカード展開、session、sleepable プログラムには対応していない。リンク情報のアドレスは 0 を返す。対象を増やすときは下記の関数計装を追加する。関数名、入口・出口、引数の数は `WASM_FUNCTIONS` から自動的に反映される。

`./script/smoke` またはゲスト内の `sudo /tmp/bpf-check kprobe-multi` で [検査プログラム](test/kprobe_multi.c) を実行する。3 関数の引数と符号付き戻り値、64 ビット cookie、リンクの複製と解除、未対応のロードやアタッチの拒否を確認する。

#### 関数引数のポインタから値を読む

`CONFIG_WASM_BPF_PROBE_READ=y` で raw tracepoint と kprobe.multi に 2 つの helper を追加する。どちらも GPL 互換プログラムに限り、通常の BPF と perfmon の権限検査を通す。カーネルの読み取りには lockdown の制限も適用する。`CONFIG_BPF_EVENTS` は無効のまま使える。

| helper | 読み取り元 | `vfs_write` 入口の例 |
| --- | --- | --- |
| `bpf_probe_read_user` | 現在のタスクのユーザー仮想アドレス | 第 2 引数 `buf` のデータ |
| `bpf_probe_read_kernel` | ゲストカーネルの線形メモリ | 第 4 引数 `pos` が指すファイル位置 |

例として、`vfs_write` の入口で書き込み先の位置を取得する。ストリームでは `pos` が NULL の場合がある。

```c
__s64 pos;
const void *ptr = (const void *)PT_REGS_PARM4(ctx);
if (bpf_probe_read_kernel(&pos, sizeof(pos), ptr) == 0) {
    /* pos を map に記録できる */
}
```

[実装](kernel/bpf/wasm_raw_tp.c) はユーザー側で現在のページテーブルをたどり、未割り当てページを新たに割り当てない。カーネル側は 64 ビットのアドレスと長さが線形メモリの範囲に収まることを確認してから読む。両空間のアドレスは数値が重なることがあるので、引数の型に合わせて helper を選ぶ。読み取り成功時は 0 を返す。範囲外やページ途中の読み取り失敗では要求したコピー先全体をゼロにし、`-EFAULT` を返す。文字列用の `*_str` と旧 `bpf_probe_read` は対象外。

`./script/smoke` またはゲスト内の `sudo /tmp/bpf-check probe-read` で [検査プログラム](test/probe_read.c) を実行する。自スレッドの `vfs_write` に両 API でアタッチし、ページ境界をまたぐ 8 バイトとファイル位置 123 を検査する。2 ページ目だけを `PROT_NONE` にしたときの全長ゼロ化、無効なアドレス、長さ 0、コピー先を超える長さの拒否、GPL 制限も確認する。

#### 無改造の libbpf で probe read を使う

libbpf 1.5.1 の `bpf_object__load()` は、通常の tracepoint プログラムをロードして [probe read の有無を判定](https://github.com/libbpf/libbpf/blob/v1.5.1/src/features.c#L248-L266) する。このロードに失敗すると、raw tracepoint や kprobe.multi で使う 2 つの呼び出しも [旧 helper に変換](https://github.com/libbpf/libbpf/blob/v1.5.1/src/libbpf.c#L6918-L6944) され、本来のプログラムをロードできない。

[互換パッチ](kernel/patches/0006-wasm-bpf-tracepoint-load.patch) は `CONFIG_WASM_BPF_TRACEPOINT_LOAD=y` で `BPF_PROG_TYPE_TRACEPOINT` のロードだけを有効にする。通常の verifier を通し、成功時に実際のプログラム FD を返す。この型で許可する helper は `bpf_probe_read_kernel` と `bpf_probe_read_user` のみ。イベントのコンテキストへの直接アクセス、sleepable 指定、非ゼロの `expected_attach_type` は拒否する。

**通常の tracepoint のアタッチと実行には対応しない。** ロードの成否だけで機能を判定するツールでは対応済みと表示される場合がある。`CONFIG_BPF_EVENTS` と `CONFIG_PERF_EVENTS` は無効で、`BPF_LINK_CREATE` に `BPF_PERF_EVENT` を指定すると `EOPNOTSUPP` を返す。`BPF_RAW_TRACEPOINT_OPEN` での流用や `BPF_PROG_TEST_RUN` もできない。これらの制限と FD の型を `sudo /tmp/bpf-check probe-read` で検査する。

別途、Alpine の libbpf 1.5.1 をそのままリンクし、Clang でコンパイルした `kprobe.multi` を `bpf_object__load()` でロードした。5 回とも `vfs_write` でパイプに書いた 16 バイトと、`tcp_v4_connect` でカーネル内の接続先 IP アドレス・ポートを取得できた。

#### ビルド時の変換

[カーネル側](kernel/bpf/wasm_raw_tp.c) の `WASM_FUNCTIONS` から、元の関数と同じ型で入口・出口に static tracepoint を持つラッパーを生成する。未登録のときは引数の配列を作らず、BPF 実行処理も呼ばない。ラッパーを最適化後まで残すため、中間ファイル `dist/vmlinux32.wasm` では一時的に export している。

[変換処理](script/wasm-probes.mjs) はバンドル時に関数名と export から対象を解決し、型が一致し、ラッパー内に対象への直接呼び出しが 1 個あることを検査する。元の関数とラッパーの本体を入れ替え、その直接呼び出しだけを移動後の元の本体に向ける。既存の呼び出し元や関数テーブルの番号は変わらない。デバッグ用の名前は元の番号に残るため、スタック上の `vfs_read` は計装用ラッパー、`unspin_wrap_vfs_read` は元の本体を示す。

計装済みの成果物は一時 export を取り除いた `dist/unkernel.wasm`。変換後の構造と二重適用の拒否はビルド後に `node --test test/wasm-probes.mjs` で確認できる。対象を増やすときは `WASM_FUNCTIONS`、変換処理の `targets`、ゲストと変換処理のテストを更新して再ビルドする。

### BPF ringbuf で syscall を受信する

[ringbuf パッチ](kernel/patches/0007-wasm-bpf-ringbuf.patch) は `CONFIG_WASM_BPF_RINGBUF=y` で、`BPF_MAP_TYPE_RINGBUF` の作成とゲストでの共有 mmap を有効にする。`max_entries` は 4、8、16、32、64 KiB のいずれかで、`map_flags` は 0。ユーザー空間から送信する `BPF_MAP_TYPE_USER_RINGBUF` と上書きモードには対応しない。

`CONFIG_VMALLOC_FLAT` ではカーネル内に同じページを二重マップできない。そこで容量 N に対して連続した 2N バイトと管理用ページを確保し、末尾をまたぐレコードのはみ出した部分を公開前に先頭へコピーする。ゲストには先頭 N バイトを 2 回連続してマップする。書き込めるのは読み取り位置を表す 1 ページだけ。

`./script/smoke` またはゲスト内の `sudo /tmp/bpf-check ringbuf` で [mmap の検査](test/ringbuf.c) を実行する。ゲストの `/proc/self/pagemap` で対応するページの物理ページ番号を比較し、部分マップ、範囲外の拒否、書き込み制限も検査する。さらに、verifier が `bpf_ringbuf_reserve` の成功時に `bpf_ringbuf_discard` を呼ぶプログラムを受け入れ、予約を解放せずに終了するプログラムを拒否することを確認する。

#### 無改造の libbpf 1.5.1 でイベントを受信する

[送信側](test/ringbuf.bpf.c) は `SEC("raw_tp/sys_enter")` で `ctx->args[1]` の syscall 番号を読み、指定した TID の `getpid` と `gettid` だけを選ぶ。`bpf_ringbuf_output(&events, &event, sizeof(event), 0)` で [16 バイトのイベント](test/ringbuf_event.h) を送る。raw tracepoint と kprobe.multi は同じ helper 一覧を使う。ここで検証するアタッチ先は `raw_tp/sys_enter`。

ホストで `./script/lima-build` を実行した後、arm64 の Lima ビルダーを起動したまま次を実行する。[ビルドスクリプト](script/build-ringbuf-libbpf) は Clang 22 が出力した BPF ELF を [受信側](test/ringbuf_libbpf.c) に埋め込み、SHA-256 を確認した Alpine 版 libbpf を静的リンクする。通常の `./script/smoke` では libbpf 不要の mmap と verifier の検査を行う。

```sh
limactl shell --workdir=/tmp unspin-images bash -ec 'cd ~/unspin-images && ./script/build-ringbuf-libbpf'
limactl copy unspin-images:unspin-images/dist/ringbuf-libbpf build/ringbuf-libbpf
RINGBUF_LIBBPF_CHECK=build/ringbuf-libbpf ./script/smoke
```

5 種類の容量で空のリングを検査した後、`bpf_object__open_mem()`、`bpf_object__load()` で ELF をロードし、`ring_buffer__new()` と `bpf_program__attach()` で受信を開始する。4 KiB のリングに対して `getpid` と `gettid` を交互に計 384 回呼び、32 件ずつ `ring_buffer__consume()` で読み出す。

ヘッダー込みで 1 件 24 バイトなので、171 件目と 342 件目はリングの末尾をまたぐ。全件の PID・TID・syscall 番号・順序と、読み書き位置がともに 9,216 バイトに達したことを検査する。対象外の呼び出しとデタッチ後のイベントは受信しない。

#### reserve / submit / discard / query と満杯時の挙動

同じ libbpf テストで、新しい 4 KiB のリングに対して [`on_reserve`](test/ringbuf.bpf.c) を `raw_tp/sys_enter` にアタッチする。対象 TID の `getpid` で予約と送信、`gettid` で予約と破棄、`getuid` で `bpf_ringbuf_output`、`getppid` で `bpf_ringbuf_query` を実行する。満杯でも失敗を観測できるよう、戻り値やカウンターは別の配列 map に保存する。

16 バイトの連番入りイベントに 8 バイトのヘッダーが付き、170 件で 4,080 バイトを使う。残り 16 バイトには同じ大きさのレコードが入らない。次の位置はリング先頭からの累積バイト数。

| 操作 | 読み取り位置 | 書き込み位置 | 未消費バイト |
|---|---:|---:|---:|
| 170 件を reserve → submit | 0 | 4,080 | 4,080 |
| 追加の reserve は NULL、output は `-EAGAIN` | 0 | 4,080 | 4,080 |
| `ring_buffer__consume_n(rb, 1)` | 24 | 4,080 | 4,056 |
| 末尾をまたいで 1 件を reserve → submit | 24 | 4,104 | 4,080 |
| 残り 170 件を連番どおり受信 | 4,104 | 4,104 | 0 |
| 1 件を reserve → discard | 4,104 | 4,128 | 24 |
| 破棄レコードを消費、コールバック 0 回 | 4,128 | 4,128 | 0 |
| output が 0 を返し、1 件を受信 | 4,152 | 4,152 | 0 |

`query` で取得した容量、未消費バイト数、読み書き位置を libbpf の値と照合する。上書きモードは無効で `BPF_RB_OVERWRITE_POS` は 0。複数の値を比較できるよう、検査中は他のスレッドから読み書きしない。`discard` の領域は読み手が通過するまで未消費バイトに含まれる。

#### ring_buffer__poll() で通知を待つ

上の `RINGBUF_LIBBPF_CHECK` を指定したテストで、無改造の libbpf 1.5.1 を使って以下の 7 ケースも検査する。固定版のカーネルには ringbuf の待ち行列と [タイマー割り込みで処理する irq_work](https://github.com/pithings/unkernel/blob/8c60aa603a3e57e385b2abc7217702faf9a6cf81/kernel/patches/linux/wasm-add-the-Wasm-WebAssembly-architecture.patch#L1369-L1375) がある。Step 7.3 と同じ Wasm で通知まで動作する。

[受信テスト](test/ringbuf_libbpf.c) は毎回新しいリングと epoll FD を作り、子プロセスで `ring_buffer__poll()` を呼ぶ。親は `/proc/<子の PID>/syscall` で子がその FD の `epoll_pwait` で待機中と確認してから、[送信側](test/ringbuf.bpf.c) の `raw_tp/sys_enter` を発火させる。通知抑止には `getgid` による output、強制通知には `getegid` による submit を使う。

| 待機中に行う操作 | poll の終了理由 | コールバック | 後から consume で取得 |
|---|---|---:|---:|
| 何も送らない | タイムアウト | 0 件 | 0 件 |
| 通常の output | 通知 | 1 件 | 0 件 |
| 通常の submit | 通知 | 1 件 | 0 件 |
| 通常の discard | 通知 | 0 件 | 0 件 |
| `BPF_RB_NO_WAKEUP` で output | タイムアウト | 0 件 | 1 件 |
| 同じ output の後、通常の submit | タイムアウト | 0 件 | 2 件 |
| 同じ output の後、`BPF_RB_FORCE_WAKEUP` で submit | 通知 | 2 件 | 0 件 |

通常の通知は読み手が直前のレコードまで消費した場合に発生する。最初の通知を抑えた場合は、次の通常送信でも読み手が起きず、強制通知を送ると未読分もまとめて届く。`discard` では読み手が起きて読み取り位置が進むが、poll の戻り値はタイムアウトと同じ 0 になる。

タイムアウトを期待するケースは 250 ms、通知を期待するケースは上限 3 秒で検査する。ログの時間はゲスト内で poll を呼んでから戻るまでの経過時間で、親が待機状態を確認する時間も含む。

### コマンドの読み書きを vfs-trace で追う

[`vfs-trace`](examples/vfs-trace/trace.c) は指定したコマンドのメインスレッドが呼ぶ `vfs_read` と `vfs_write` を追跡する。ファイル位置、要求バイト数、実際の戻り値、ゲスト内の経過時間を標準エラーへ出力する。コマンドの標準出力と終了コードはそのまま使える。シグナルで終了した場合は 128 にシグナル番号を加えて返す。

[カーネルをビルド](#macos-からビルドする) してから、ホストで次を実行する。`--vfs-trace` は既存のカーネルを使い、無改造の libbpf 1.5.1 を静的リンクしたトレーサーと検証用コマンドだけを追加ビルドする。

```sh
limactl start unspin-images
./script/lima-build --vfs-trace
limactl stop unspin-images
./script/smoke --vfs-trace
./script/smoke --vfs-trace --console
```

対話モードではゲスト内で次を実行する。指定したコマンドも root で動くので、信頼できるコマンドを使う。終了は **Ctrl+]**。

```sh
sudo /tmp/vfs-trace --preview -- dd if=/etc/alpine-release of=/tmp/copy bs=4 status=none
```

7 バイトのファイルを 4 バイトずつコピーすると、2 回目の read は 3 バイト、続く write の要求量も 3 バイトになる。最後の read は EOF で 0 を返す。

```text
vfs-trace tid=103 op=read pos=0 requested=4 result=4 duration_ns=296000 data="3.24"
vfs-trace tid=103 op=write pos=0 requested=4 result=4 duration_ns=179000 data="3.24"
vfs-trace tid=103 op=read pos=4 requested=4 result=3 duration_ns=43000 data=".4\x0a"
vfs-trace tid=103 op=write pos=4 requested=3 result=3 duration_ns=52000 data=".4\x0a"
vfs-trace tid=103 op=read pos=7 requested=4 result=0 duration_ns=36000
vfs-trace received=5 dropped=0
```

- [BPF プログラム](examples/vfs-trace/trace.bpf.c) は `kprobe.multi` と `kretprobe.multi` の 2 本のリンクを使い、cookie で read と write を区別する。入口で `bpf_probe_read_kernel` により開始位置を読み、ユーザーバッファのアドレス、要求量、時刻とともに保存する。`pos=-` は位置の指定がないストリーム、`<fault>` は読み取り失敗を示す。
- データは既定で取得しない。`--preview` を指定すると、関数が戻った時点で `bpf_probe_read_user` を使い、成功したバイト数と要求量の範囲で先頭 32 バイトまでを取得する。改行などは `\xNN` で表示する。バッファを他のスレッドが変更すると実際の書き込み内容と異なる場合がある。
- 戻りごとに [イベント](examples/vfs-trace/trace.h) を 64 KiB の ringbuf に reserve / submit し、親プロセスが `ring_buffer__poll()` で受信する。終了時に未読分を回収する。`dropped` はリング満杯、呼び出しの入れ子、入口と戻りの cookie 不一致で記録できなかった件数。
- 別スレッドや子孫プロセスは追跡しない。2 関数を通らない転送も対象外。例えば、この Alpine の BusyBox で `cat /etc/alpine-release` の標準出力をパイプに接続すると `sendfile` を使うため 0 件になる。

[`./script/smoke --vfs-trace`](test/vfs_trace.rb) は [検証用コマンド](test/vfs-trace-workload.c) をプレビューの有無で 2 回実行する。短い read、EOF、書き込み失敗（`-EBADF`）、パイプのバイナリデータ、子孫プロセスの除外と終了コードを検査し、さらに実際の `dd` の出力とイベント列を照合する。

## macOS からビルドする

Linux のソースツリーはファイル名の大文字小文字を区別する必要があるため、Lima の Ubuntu VM 内に置く。ホスト側では Lima、Git、Node.js 26 と配布版のイメージを使用する。初回は次の手順で専用 VM を作成する。

```sh
limactl start --name=unspin-images --tty=false --plain --cpus=6 --memory=10 --disk=45 template:ubuntu-26.04
./script/lima-build --setup
limactl stop unspin-images
```

2 回目以降は Linux のソースとビルド済みのツールを再利用できる。

```sh
limactl start unspin-images
./script/lima-build
limactl stop unspin-images
./script/smoke
```

`--setup` は専用 VM 内で apt の依存パッケージをインストールする。Lima での作業場所はゲストの `~/unspin-images`。ホストのホームは共有しない。Linux で直接ビルドする場合は Ubuntu 26.04 で `./script/linux-deps`、`./script/build-kernel`、`./script/bundle` の順に実行する。最後の工程では Node.js 26 と配布版イメージが必要。

## カーネルと成果物

- [追加パッチの一覧](kernel/patches/series) は上流パッチの適用後、ビルド ID の計算前に適用する。`CONFIG_WASM_STATIC_TRACEPOINTS=y` が `TRACEPOINTS` を選択し、カーネル内の C コールバックを有効にする。6 種の raw tracepoint と 3 関数の入口・出口はこのコールバックと既存の BPF リンク管理を使う。ftrace、perf は使わず、ビルド時に `CONFIG_BPF_EVENTS` が無効なことを検査する。
- `script/prepare-linux` は前回適用したパッチ列を `build/unspin-linux.patch` に保存する。再ビルドでは同じ変更を重ねず、パッチ列が変わったときは前回分を戻してから適用する。
- [unkernel の固定リビジョン](https://github.com/pithings/unkernel/tree/8c60aa603a3e57e385b2abc7217702faf9a6cf81) の Linux 7.3.8 とパッチ一式を使用する。上流の `kw_defconfig` に [kernel/ebpf.config](kernel/ebpf.config) を重ね、ビルド後にも全項目が反映されたことを検査する。非特権ユーザーの BPF はデフォルトで無効にする。
- Ubuntu の LLVM 22 を使い、上流のパッチを当てた LLD を単独でビルドする。kwemu は Zig 0.16.0 でコンパイルし、上流の `kernel/build.sh kernel` で Wasm を生成する。
- `dist/vmlinux32.wasm` を計装してから、配布版の initramfs、起動引数、データディスクのひな形を上流の bundler で組み込む。元のカーネルにだけ適用できる SMP 差分は除外する。kwemu ABI、ホストからのインポート、再利用した各セクションを照合する。
- 成果物は `dist/unkernel.wasm`、`dist/kernel.config`、`dist/bpf-check`、`dist/io-check` と検証用の `dist/SHA256SUMS`。ソース取得先の `build/` と生成物の `dist/` は Git 管理外。

上記の設定でビルドした Wasm は 12,274,043 バイト。reserve / submit / discard / query を追加する前の 12,274,036 バイトから 7 バイト増えた。同じ環境で再ビルドし、SHA-256 の一致を確認した。

```text
f99367bc18654e629e3ebc80087cfda79e5bf1eddc568b89ff5b3127072b5b40  unkernel.wasm
```

## 旧 eBPF 版の起動確認の記録（2026-12-24）

Apple Silicon、macOS 27.2.1、unspin 0.2.0 同梱の Spinel 版 VM（Wardite 1.5.0、wardite-unkernel 0.4.0）。Linux 7.3.8+ と Alpine 3.24.4 を使用した。

| カーネル | ビルド ID | root での BPF_MAP_CREATE | 電源オフ |
| --- | --- | --- | --- |
| 配布版 | `bdb9ff8723eb` | `ENOSYS` | exit 0 |
| eBPF 版 | `e0aa339853bf` | 成功 | exit 0 |

eBPF 版は Ubuntu 26.04 arm64 の LLVM 22.1.2、上流指定の 22.1.8 の LLD ソースとパッチ、Binaryen 133 でビルドした。生成した `unkernel.wasm` は 12,014,024 バイト。同じ作業ツリーからの再ビルドでカーネルの SHA-256 が一致した。

```text
8a8c2bb10705466b5340f0756e5ad7ddde215cfcf0fd63c30f5a37b177297fcd  unkernel.wasm
```

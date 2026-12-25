# unspin-images

[unspin 0.3.0](https://github.com/udzura/unspin/releases/tag/v0.3.0) 用に eBPF を有効にした 1 CPU 版の Linux をビルドし、Homebrew の `unspin-vm` で Alpine を起動する実験。

## static Tracepoint で I/O を計測する

```sh
./script/smoke --io
./script/smoke --io --console
```

自動テストは [ゲストのデモ](test/io-demo) で 256 KiB ずつの転送を 4 種類実行し、計測値とアクセス権を確認して停止する。対話モードでは Alpine で `sudo /tmp/io-demo` を実行する。終了は **Ctrl+]**。`--io` のときだけ空の一時 ext4 ディスクを `/data` にマウントし、VM 停止後にディスクごと破棄する。

[組み込みドライバ](kernel/patches/0002-unspin-io.patch) は root 用の `/dev/unspin-io` を開くたびに `sys_exit` と `block_rq_complete` を購読する。最初の読み出し時にその区間のカウンタを返し、最後の参照を閉じると解除する。アプリケーション側は成功した `read(2)` と `write(2)` のバイト数。端末、パイプ、ソケットも含み、`readv` や `mmap` は対象外。ブロック側は全デバイスで正常に完了した読み書きのバイト数とエラー通知の件数。いずれもゲスト全体が対象で、他の処理や ext4 のメタデータ更新も含む。

## ビルド済みのカーネルを試す

```sh
./script/smoke --stock
./script/smoke
```

どちらも同じ [検査プログラム](test/bpf.c) を vsock で送り、ゲストの root で 1 要素の BPF array map を作成する。配布版は `ENOSYS` を期待する。自前ビルドではさらに [ゲスト内のテスト](test/bpf-demo) を実行する。

- macOS では Homebrew 版 unspin 0.3.0、Ruby 4.0、隣の `../unspin` で `spin vendor` 済みの wardite-unkernel 0.4.1（旧 0.4.0 も探索） を使う。別の場所を使う場合は `UNSPIN_VM_BIN` に VM 実行ファイル、`WARDITE_UNKERNEL_DIR` に wardite-unkernel のソースルートを指定する。
- 配布版の `unkernel.wasm` と `alpine.erofs` は `unspin prepare` で取得しておく。参照先は `${UNSPIN_HOME:-$HOME/.unspin}/images/` 以下。両ファイルの SHA-256 は [unspin 0.2.0 の値](https://github.com/udzura/unspin/blob/v0.2.0/lib/unspin/images.rb) で検査する。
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

初期値が `0` の map に `42` を書き込む。対象ポートへの接続を 1 回拒否すると、カウンターは `43` になる。繰り返し実行でき、毎回デモが作った pin と子 cgroup だけを削除する。bpffs はデモ自身がマウントした場合に限りアンマウントする。

**Ctrl+]** で一時 VM を停止し、ホストに戻る。ゲスト内の変更は残らない。配布版と比較する場合は `./script/smoke --stock --console` で起動し、`sudo /tmp/bpf-check` を実行する。配布版には `/tmp/bpf-demo` を転送しない。

### ゲストで map を共有し、接続拒否を数える

手順を個別に試すには、eBPF 版のゲスト内で bpffs をマウントし、`pin` で新しい map にパスを付ける。`read` と `write` は毎回 `BPF_OBJ_GET` で開き直し、キー 0 の符号なし 64 ビット値を読み書きする。引数なしの `/tmp/bpf-check` は従来どおり map の作成とクローズだけを確認する。

```sh
sudo mount -t bpf bpf /sys/fs/bpf
sudo /tmp/bpf-check pin /sys/fs/bpf/count
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 0
sudo /tmp/bpf-check write /sys/fs/bpf/count 42
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 42
sudo /tmp/bpf-check connect4 /sys/fs/bpf/count
sudo /tmp/bpf-check read /sys/fs/bpf/count      # 43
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

- [追加パッチの一覧](kernel/patches/series) は上流パッチの適用後、ビルド ID の計算前に適用する。`CONFIG_WASM_STATIC_TRACEPOINTS=y` が `TRACEPOINTS` を選択し、カーネル内の C コールバックを有効にする。ftrace、perf、BPF の tracepoint アタッチは使わない。
- `script/prepare-linux` は前回適用したパッチ列を `build/unspin-linux.patch` に保存する。再ビルドでは同じ変更を重ねず、パッチ列が変わったときは前回分を戻してから適用する。

- [unkernel の固定リビジョン](https://github.com/pithings/unkernel/tree/8c60aa603a3e57e385b2abc7217702faf9a6cf81) の Linux 7.3.8 とパッチ一式を使用する。上流の `kw_defconfig` に [kernel/ebpf.config](kernel/ebpf.config) を重ね、ビルド後にも全項目が反映されたことを検査する。非特権ユーザーの BPF はデフォルトで無効にする。
- Ubuntu の LLVM 22 を使い、上流のパッチを当てた LLD を単独でビルドする。kwemu は Zig 0.16.0 でコンパイルし、上流の `kernel/build.sh kernel` で Wasm を生成する。
- `dist/vmlinux32.wasm` に配布版の initramfs、起動引数、データディスクのひな形を上流の bundler で組み込む。元のカーネルにだけ適用できる SMP 差分は除外する。kwemu ABI、ホストからのインポート、再利用した各セクションを照合する。
- 成果物は `dist/unkernel.wasm`、`dist/kernel.config`、`dist/bpf-check` と検証用の `dist/SHA256SUMS`。ソース取得先の `build/` と生成物の `dist/` は Git 管理外。

## 起動確認の記録（2026-12-24）

Apple Silicon、macOS 27.2.1、unspin 0.2.0 同梱の Spinel 版 VM（Wardite 1.5.0、wardite-unkernel 0.4.0）。Linux 7.3.8+ と Alpine 3.24.4 を使用した。

| カーネル | ビルド ID | root での BPF_MAP_CREATE | 電源オフ |
| --- | --- | --- | --- |
| 配布版 | `bdb9ff8723eb` | `ENOSYS` | exit 0 |
| eBPF 版 | `e0aa339853bf` | 成功 | exit 0 |

eBPF 版は Ubuntu 26.04 arm64 の LLVM 22.1.2、上流指定の 22.1.8 の LLD ソースとパッチ、Binaryen 133 でビルドした。生成した `unkernel.wasm` は 12,014,024 バイト。同じ作業ツリーからの再ビルドでカーネルの SHA-256 が一致した。

```text
8a8c2bb10705466b5340f0756e5ad7ddde215cfcf0fd63c30f5a37b177297fcd  unkernel.wasm
```

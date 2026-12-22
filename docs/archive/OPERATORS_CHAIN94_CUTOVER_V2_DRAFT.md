> SUPERSEDED 2026-12-10 by docs/OPERATORS_CHAIN94_N7_CUTOVER.md (4-validator chain 94 is evidence only)
# 链 94 原地升级上线：运维手册（第 2 版，草案）

> **负责人决定（2026-12-09）：上线对象是 7 节点的链 94。** 即 gov5 主链回放输出 n7h t-final：链号 94，7 个验证者（gov5 位置 0、1 加一个跟随节点，rs 位置 2–4，n42-26 位置 5–6），创世哈希 0x359df452…9670，回放链头 HEIGHT 14,741,720（审计通过 HEIGHT 1–14,741,720），出块间隔 8000 毫秒，超时 12000/60000 毫秒，任期 8。数据在 `/data/blockchain/gov5-work/replayp1/n7h/t-final`（119 GB，只读，任何测试只用写时复制的副本）。
> **本文件是按 4 节点的链 94（停在 HEIGHT 14,704,593）写的，不是上线对象的手册，不得用于上线。** 4 节点那条链和它的四把密钥继续冻结，只作证据保留。
> 7 节点上线手册在回放数据联合出块验证（mxrp，路径 2 即上线演练）通过后按实测步骤写出；届时本文件中与节点数无关的内容（版本和校验和、计时规则、日志与查询接口的限制、已知问题）会并入。
> **负责人决定（2026-12-09）：7 把验证者密钥沿用，不重新生成。** 这些密钥在此前的测试里签过名，所以上线时每个成员必须带投票下限，下限高于该密钥在任何一次运行里签过的最高视图（记录在 `/data/n42-build/mxrp/KEY-VIEWS.md`）。验证结束后，这 7 把密钥在上线前不再进入任何进程。
> 保底要求（负责人，2026-12-09）：在 gov5 主链回放后的数据上，三端必须能正确、安全地共识出块。任何一组上线版本都要先在回放数据上通过联合出块验证。


> **草案（2026-12-07）：mx7702b（三家混合轮）和 mxup（升级演练）已经做完，三家都判定通过（2026-12-07），测试结果已填入。剩下标 【待填：…】 的地方要由运维或各家给出（命令、目录、地址、记录里的数值、时限等）。协调者已通读确认（2026-12-07）。剩下的空项只有负责人和运维的输入（主机地址、端口、对端清单、冷备份保留天数）；这些填完、负责人下令之前，不得按本手册执行。**
>
> 本手册取代 `OPERATORS_CHAIN94_CUTOVER.md`（旧版本 gov5 47dfc73a、rs 2646faf91、n42-26 2fb9dc3）。旧手册中仍然有效的内容在这里保留；变化的地方都标了“变化”。

读数约定（不变）：**高度（HEIGHT）**是链上第几个块；**视图（VIEW）**是共识轮次，超时会跳过。两者都在 1470 万附近，不要混淆。投票下限是视图。

---

## 1. 改了什么，为什么用新版本

- 链 94 于 2026-12-04 在旧版本上停下：**高度 14,704,593**，哈希 0x9a375bc28a292a84af7127a686fb4f3bbd6f0f2128a41516bac4d785c65c0c54，该块的**视图 14,741,088**。停链时各节点处在超时中。
- 负责人决定：链 94 直接用新版本上线。新版本：gov5 3fc75ccb，rs c603986c0，n42-26 104df49c。
- 因此上线不再是“从导出包导入后启动”，而是：**在停下的数据目录上原地换程序，然后启动。** 不导入导出包，不需要投票下限（每把密钥的投票记录都在自己的数据目录里）。
- 为什么换新版本：
  - **视图超时（AM45）：** genesis 写的是 6 秒 / 30 秒，小于 8 秒的出块间隔，旧版本每个任期都要超时一次。新版本三家统一按有效值 **12 秒 / 60 秒** 运行，genesis 和 genesis 哈希不变。一个任期出满 8 个块，不再超时。
  - **超时重发（AM42 第 2 条）：** 视图卡住时，每 12 秒重发一次自己的超时消息，不再跟着退避间隔走。
  - **执行层分歧修复：** n42-26 在 Profile 1 上去掉 `0x0302` 预编译（旧版 n42-26 有 19 个预编译，另两家 18 个）；gov5 的 P256VERIFY（`0x100`）只接受正好 160 字节的输入。旧版本上这两处是潜伏的分歧，链 94 至今没有区块触发过。
  - **查询接口修复：** 带过滤条件的日志查询不再漏日志，只推送已提交的区块；`latest` 统一为已提交链头；n42-26 按区块号的 `eth_call` 修好；gov5 的原始交易字节改为标准编码；gov5 的 `safe` / `finalized` 有值。详见第 11 节。
  - **交易池：** 三家在提交时直接拒绝本链不可打包的 EIP-7702 等交易（-32000，固定的报错文本），不再“拿到哈希却永远不打包”。

## 2. 上线的形态（负责人已定，不变）

| 位置 | 客户端 | 角色 |
|---|---|---|
| 0 | gov5 | 验证者 |
| 1、2 | rs | 验证者 |
| 3 | n42-26 | 验证者 |
| 无 | gov5 | 跟随节点，对外提供接口 |

- 4 个验证者，容忍 1 个出错，法定数量 3。验证者集合固定（AM40）。
- 主机、时间、是否把密钥搬离构建机：负责人决定（第 15 节）。

## 3. 程序（每家的版本和校验值）

| 客户端 | 版本（完整） | 文件 | sha256 |
|---|---|---|---|
| gov5（位置 0 和跟随节点） | 3fc75ccb63696e0a33a8e930f1e267c1a562dff0 | `/data/blockchain/gov5-work/p1mixed/bin/n42-3fc75ccb` | 06807419019e857be5ae1d31523ba1503ef2f7a228a3e2e483cda858a91dad82 |
| rs（位置 1、2） | c603986c0d7a150e711620db60f6d67408d6e816 | `/data/n42-build/bin-rs-c603986/n42` | fe0fe94dbc4b4b0fc0b8ccd04cf14512b60232653a8bb97f45320d73a1a8dd79 |
| | | `h2_validator` | 7934a36f88e7e1ed38e61478715675535c36f3d0a444b728e27dc1d19634100d |
| | | `n42-init-snapshot`（只在重新导入时用） | 3b2787febb905f1e8ad4aaa8ae3de14ac3fc1a757d7fe13c7651851e274c4b17 |
| n42-26（位置 3） | 104df49c199d23effe21ab9d8f097b902b05629f | `/data/n42-build/bin-pin-104df49c/n42-node-pin-104df49c` | 59e34bb090ba2c6981aaded47e060c131cd75f549ea173e42833e8231917eae6 |
| | | `n42-init-snapshot-pin-104df49c`（只在重新导入时用） | 12c75b4e3a3d48d3857e8bdbe447137a164fa49dde90dab2e34a3c3d6d598aa0 |

- 以上是 mx7702b 和 mxup 用的程序。**最终放行的程序和校验值：与上表一致（三家确认，2026-12-07）。**
- n42-26 104df49c 包含 #134 #135 #138 #139 #140 #141 #144；reth 适配提交 1243a6182c7b2a8d348243ded180e44c4ffa6589。
- gov5 3fc75ccb 包含 AM45 计时（e5f2115c）、P256VERIFY 长度修复、日志修复、事件不阻塞、融合哈希校验。 另含联合测试中发现的两个修复：共识引擎与视图证书客户端的加锁顺序死锁（466cf086）、创世处兄弟区块的追块切换（88f5000b）。

**一律复制上表的文件，核对 sha256，不要自己重新编译。** 三家的编译都不保证逐字节可复现。编译命令只用于审计：

```
# gov5（go1.26.8 linux/amd64；与 make n42 的结果不逐字节相同）
git checkout 3fc75ccb
GOTOOLCHAIN=local CGO_ENABLED=1 go build -p 8 -tags nosqlite,noboltdb -o n42 ./cmd/n42

# n42-26（Rust 1.97.1；../reth 必须是干净的适配源码 1243a618）
git -C <工作树> rev-parse HEAD          # 必须是 104df49c…
git -C <工作树> status --porcelain      # 必须为空
bash <工作树>/scripts/check-reth-source.sh <reth 源码>
cargo build --release --locked -p n42-node-bin --bin n42-node --bin n42-init-snapshot

# rs（分两次编译；产物在 target/release/ 和 target/release/examples/）
git -C <工作树> checkout --detach c603986c0d7a150e711620db60f6d67408d6e816
cargo build --release -p n42 --bin n42 --bin n42-init-snapshot
cargo build --release -p n42-h2-node --example h2_validator --example h2_keygen
```

rs 的编译命令就是 `bin-rs-c603986` 实际用的命令（rs 确认，2026-12-07）。构建机上外面还套了一层 `flock`、`nice`、`taskset` 和目标目录设置，只是本机的使用约定，别的机器不需要。

旧程序（47dfc73a、2646faf91、2fb9dc3）留在原处，**只**在第 10 节的回退里用，而且只用在冷备份上。

## 4. 只能由负责人亲自做的事（不变）

- 把 4 把验证者密钥、带委员会池种子的 genesis 文件从构建机搬到各台主机。
- 复制 gov5 验证者的数据目录（目录里带着密钥 0，复制目录就是搬动密钥）。
- 给出最终的上线放行。

任何人不得把密钥或种子放进代码仓库、消息、日志或工单。

## 5. 数据目录（交接物）

停链后的数据目录就是交接物，**原地升级用的就是它们**。冻结规则不变：在维护窗口之前，这些目录不得启动，这四把密钥不得在任何进程里运行。

| 成员 | 构建机上的原件（保持不动） | 大小 |
|---|---|---|
| gov5 验证者（密钥 0） | `/data/blockchain/gov5-work/p1mixed/mxcp1L/m0` | 约 131 GB |
| gov5 跟随节点 | `/data/blockchain/gov5-work/p1mixed/mxcp1L/f1` | 约 5.6 GB |
| rs 验证者（密钥 1、2） | `/data/n42-build/mxcp1-data/m1`、`m2` | 每个约 18.2 GB（按字节），`du` 显示 14 GB |
| n42-26 验证者（密钥 3） | `/data/n42-build/matrix-n42-26/mxcp1/v3/node` | 实占 4.0 GB，按字节 7.5 GB（稀疏文件） |

- 旧手册把 rs 和 n42-26 的停链目录列为“仅作备用和证据”，因为当时计划在上线时重新导入导出包。**变化：** 现在直接在这些目录上升级。rs 和 n42-26 已确认（2026-12-07，只读检查，没有启动、没有打开目录里的文件）：这两组目录就是 2026-12-04 停在高度 14,704,593 的那一份，目录内结构完整。
- rs：`m1`、`m2` 里各有 `el/`、`consensus/` 和 `node.key`。执行层和验证者共用的 jwt 文件在上一级目录（`/data/n42-build/mxcp1-data/jwt.hex`），复制时一并带上。`/data/n42-build/mxcp1-data/m1-pre-trieclear` 是更早的副本，**不是**升级对象。
- n42-26：成员目录是 `v3/node`（里面有 `consensus/` 和 `reth/`），复制整个 `node/`。`v3/` 下的 `node-pre-cold`、`evidence-refused-restart-0419` 是证据，不得启动。
- 整个目录一起复制，不得只复制 chaindata 或单个子目录。gov5 目录内有 `chaindata/`、`keystore/`（验证者只有一把密钥，跟随节点为空）、`network-keys`、`log/`。
- 导出包 `/data/blockchain/gov5-work/p1mixed/mxcp1L/bundle` 只在某个成员要从头重建时才用（第 12 节）。

**各密钥停链时签过的最高视图（2026-12-04，冻结后不变）**

| 密钥 | 最高签名视图 | 内容 |
|---|---|---|
| 0（gov5） | 14,741,096 | 超时消息 |
| 1（rs） | 14,741,089 | |
| 2（rs） | 14,741,089 | |
| 3（n42-26） | 14,741,096 | 超时消息 |

原地升级**不带投票下限**。旧手册的 F = 14,741,104 只用于从导出包启动，这次不用。

## 6. 上线前的检查

**维护窗口前一天到开始前**

1. mx7702b 通过：已通过（2026-12-07，三家都判定通过）。各单元通过；单元 3（全体成员同时冷启动）按设计作废，由 3b' 替代并通过。最终链头高度 964 在五个接口上一致，高度 0 到 962 逐块比对哈希、状态根、收据根，没有不一致。视图 816 丢了一个视图（12 秒），不影响安全，见第 14 节。
2. mxup 通过（步骤 2 到 4c、4d）：已通过（2026-12-07，三家都判定通过）。步骤 2、3、4 的全部分支、4b、4d 通过，任何分支里没有双签；4c 出现了预期的分歧（第 16 节）。mxup 对“各成员能否分批升级”的结论：**一次停机内全部升级。** 测试里分批换程序本身是安全的，链也没停；但 4c 中旧 n42-26 遇到第一笔 `0x0302` 调用就停在高度 373，4d 中回退的旧程序几乎不投票，所以所有成员在一个窗口内换完，换完之前链不对外开放。本手册按“一个维护窗口内全部升级”执行（第 7 节）。
3. 每台主机上的程序 sha256 与第 3 节一致。
4. 三家同时就位；协调者已给出窗口的开始时间。
5. 每台主机的空闲磁盘够放一份冷备份（gov5 验证者约 131 GB，rs 每个成员约 18.2 GB，n42-26 按 7.5 GB 算，都要加余量）。内存：rs 每个成员预留不少于 16 GB（执行层实测峰值约 11.5 到 11.9 GB，验证者程序不到 1 GB；两个 rs 成员在同一台主机上就是 32 GB），n42-26 不少于 4 GB。
6. 每家的启动命令已经写好，与旧命令逐行比对：只有第 8 节列出的地方不同。

**每次启动前（不变）**

1. 一把密钥只在一个进程里运行。确认没有任何旧进程、旧副本在运行。查真正的进程号（不是包装脚本），`ls -l /proc/<pid>/exe` 看程序路径。
2. 端口全部空闲（TCP 和 UDP）。
3. 主机时钟同步。
4. n42-26 的共识目录里没有 `epoch_schedule.json`。
5. gov5：
   - 网络身份密钥：如果数据目录里的 `network-keys` 还是旧的公开测试值，在本窗口内按第 8.4 节更换，对端清单按新标识重新生成；
   - 跟随节点的密钥目录为空，验证者目录里只有它自己那一把；
   - 投票记录和密钥来自同一个节点，绝不混配；
   - 没有残留的锁文件；旧日志已归档。
6. rs 交易池上限已设置（待处理和排队各 50,000，每个发送者 64）。
7. 不设置任何超时相关的参数或环境变量（第 8 节）。

## 7. 升级步骤（一个维护窗口）

**硬性规则**

- **先做冷备份。** 每个数据目录在新程序第一次启动之前，在进程全部停下的状态下完整复制一份。
- **新程序写过的数据目录，绝不再用旧程序启动。** 格式上旧程序也许能启动，但执行规则不同（`0x0302`、P256VERIFY），附加的记录会变旧，而且从没测过。
- **一把密钥一个进程。** 冷备份和正在运行的目录不得同时启动。
- **所有成员在同一个窗口内换程序。**
- **在每个成员都跑上新版本之前，链不对外开放**：不开放外部接口，不接受外部交易。
- **只要还有任何旧程序在运行（新旧混合期间，包括回退期间）**：不发任何触及 `0x0302` 的交易（CALL、STATICCALL、DELEGATECALL、转账、访问列表、BALANCE、EXTCODE*），不发任何输入长度不等于 160 字节的 P256VERIFY（`0x100`）调用。

正常情况下这次升级没有混合期：链已经停了，旧程序不会再启动。上面最后一条只在出了问题、需要回退时才起作用。

**步骤**

1. **确认全部停着。** 五个旧进程都已退出（2026-12-04 已停）。端口空闲。
2. **搬到目标主机（如负责人决定换主机）。** 由负责人复制。复制后核对大小和清单校验值：
   `find <目录> -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum`
   构建机上的原件保持不动。
3. **冷备份。** 在每台主机上，进程停着时：`cp -a <数据目录> <冷备份目录>`，再用上面的命令比对两边的清单校验值。如果数据目录是从构建机复制过来的，构建机上的原件也可以充当冷备份，但必须先核对校验值一致，并且原件在整个上线期间不得启动。
4. **记录升级前的数值**（只读，不启动任何程序）：每把密钥的最高签名视图（与第 5 节一致）；n42-26 的 `consensus_state.json` 里的 `consecutive_timeouts` 和 `current_view`，以及 `timeout_count.bin` 是否存在（旧版本上不应存在）。各把密钥存的连续超时次数 c（按停链前的日志推算，上线时只读核对）：
   - 密钥 0（gov5）：c = 1。核对：第 10 节回退第 2 步的读取工具输出里的 `timeouts`，或新程序启动后第一条 `hotstuff: recovering persisted state` 里的 `timeouts=`。
   - 密钥 1、2（rs）：c = 0（两把都是）。核对：第 10 节回退第 2 步的读取命令，输出末尾的 `c`。
   - 密钥 3（n42-26）：预计 c = 2。核对：`<成员目录>/consensus/consensus_state.json` 里的 `consecutive_timeouts`。
   - 读到的 c 和上面不同：记下来，报协调者，按第 9.1 节的公式重算等待时间。
5. **换程序。** 启动脚本指向第 3 节的新文件。启动前再核对一次 sha256。旧程序文件放到一边，不删。
6. **启动**，顺序如下（第 8 节给出命令）：
   1. gov5 验证者，然后 gov5 跟随节点。通过第 9.3 节的核对后再往下。
   2. rs 两个验证者（每个先启动执行层，再启动验证者程序）。
   3. n42-26 验证者。
   - 到第 3 个验证者上线之前链不会出块，这是正常的（法定数量 3）。
   - 启动之间不要停顿太久，整个启动应在 5 分钟（从第一个验证者启动到最后一个验证者启动） 内完成。
7. **等第一个新块**（第 9 节）。
8. **上线后核对**（第 9.4 节）。全部通过后，协调者宣布“所有成员已在新版本上”，链才可以对外开放，混合期的交易限制随之解除。
9. 冷备份保留 【待填：保留天数，由负责人决定】 天，之后按完整路径删除。

## 8. 启动命令

### 8.1 gov5 验证者和跟随节点

**变化：没有。** 命令与旧手册 §13.2 完全相同，只换程序文件。

```
# 验证者
n42 --chain private --profile n42 --data.dir <验证者数据目录> \
  --p2p.no-discovery --p2p.local-ip <ip> --p2p.host-ip <ip> \
  --p2p.tcp-port <tcp> --p2p.udp-port <udp> --p2p.min-sync-peers 0 \
  --http --http.addr 127.0.0.1 --http.port <rpc> --http.api eth,web3,net,txpool \
  --engine.miner --engine.etherbase <验证者 0 的地址，同旧手册> \
  --p2p.peer <rs1> --p2p.peer <rs2> --p2p.peer <验证者3> --p2p.peer <跟随节点>

# 跟随节点
n42 --chain private --profile n42 --data.dir <跟随节点数据目录> \
  --p2p.no-discovery --p2p.local-ip <ip> --p2p.host-ip <ip> \
  --p2p.tcp-port <tcp> --p2p.udp-port <udp> --p2p.min-sync-peers 0 \
  --http --http.addr 127.0.0.1 --http.port <rpc> --http.api eth,web3,net,txpool \
  --ws --ws.addr 127.0.0.1 --ws.port <ws> \
  --p2p.peer <验证者0> --p2p.peer <rs1> --p2p.peer <rs2> --p2p.peer <验证者3>
```

- **gov5 验证者不得开启 `--ws`，不得把 `eth` 绑定到任何对外地址；HTTP 只绑 127.0.0.1；IPC 保持仅本用户可访问。** 程序本身不检查这一条，靠运维遵守。对外查询用跟随节点。
- 不传 `--config`。新版本在 Profile 1 上遇到 `ancient_db` 或 `parallel_evm` 会拒绝启动；`--chain` 必须是 `private`。
- 不带 `--consensus.vote-floor`（数据目录里有投票记录）。
- 可选的新参数：`--rpc.maxfilters`（默认 10000），可以不传。
- 不设置任何 `N42_*` 环境变量。

### 8.2 rs 验证者（位置 1、2）

**变化：只换程序目录。** 不再导入（不跑 `n42-init-snapshot`），不带下限。

```
# 执行层（与旧手册 §12 第 2 步相同）
n42 node --datadir D/el --chain G --authrpc.addr 127.0.0.1 --authrpc.port <auth> --authrpc.jwtsecret <jwt> \
  --http --http.addr 127.0.0.1 --http.port <rpc> --http.api eth,net,web3,txpool --port <p2p-el> \
  --disable-discovery --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip --ipcdisable \
  --txpool.pending-max-count 50000 --txpool.queued-max-count 50000 --txpool.max-account-slots 64

# 验证者（与旧手册 §12 第 3 步相同，但去掉 --consensus.vote-floor）
h2_validator --datadir D/consensus --chain G --index <位置> --bls-key-file <密钥> --node-key <网络密钥> \
  --el http://127.0.0.1:<auth> --el-rpc http://127.0.0.1:<rpc> --jwt <jwt> \
  --listen /ip4/<ip>/tcp/<p2p> --propose --peer <其他每个成员和 gov5 验证者>
```

- 旧手册里 F 就只在第一次启动时给，之后不带。这次同样不带。
- `--timeout-ms` 在 Profile 1 上会被拒绝启动。不要加任何超时参数。
- 新版本会在投票记录后面追加一个可选的扩展（N42TOUT1，只在连续超时次数大于 0 时写）。旧程序不认识它，这也是不得降级的原因之一。
- 子目录名（rs 确认）：D 是成员目录（`m1` 或 `m2`）。D/el 就是 `<成员目录>/el`（执行层，`--datadir`）；D/consensus 就是 `<成员目录>/consensus`（验证者状态：`vote-log.bin`、`vote-floor.bin`、`consensus-checkpoint.json`、`block-journal/`，`m2` 另有 `cp1-anchor-qc.bin`）。`<jwt>` 是上一级目录的 `jwt.hex`。新程序不改磁盘上的其他东西。

### 8.3 n42-26 验证者（位置 3）

**变化：只换程序路径。** 不跑 `n42-init-snapshot`，不设 `N42_CONSENSUS_VOTE_FLOOR`。

与 2026-12-04 链 94 启动脚本相同，只换程序文件（n42-26 确认）。H 是成员目录（构建机上是 `/data/n42-build/matrix-n42-26/mxcp1/v3`），H/node 是数据目录。

```
env -i PATH=$PATH HOME=$HOME \
  RUST_LOG=info,libp2p_mdns=off,n42::cl::rejoin=debug \
  N42_VALIDATOR_KEY=@<密钥 3 的文件> \
  N42_P2P_KEY=@<密钥 3 的网络密钥文件> \
  N42_TRUSTED_PEERS=<其他成员的地址，逗号分隔，必须包含 gov5 验证者> \
  N42_DATA_DIR=H/node/consensus \
  N42_CONSENSUS_PORT=<共识端口> N42_STARHUB_PORT=<StarHub 端口> N42_LISTEN_IP=<监听地址> \
  N42_ENABLE_MDNS=0 N42_ENABLE_DHT=0 N42_MEM_LOG_SECS=60 N42_H2_IDENTIFY_PRIVATE=1 N42_NO_AUTO_CONNECT=1 \
  setsid taskset -c <CPU> nice -n 5 n42-node-pin-104df49c node \
    --chain G --datadir H/node/reth --disable-discovery \
    --addr <执行层 p2p 地址> --port <执行层 p2p 端口> --max-inbound-peers 0 --max-outbound-peers 0 \
    --http --http.addr 127.0.0.1 --http.port <rpc> \
    --authrpc.addr 127.0.0.1 --authrpc.port <auth> \
    --ipcdisable --engine.persistence-threshold 0 --color never
```

- 网络密钥用原来的文件：其他成员的对端清单写的是它的标识。
- 固定不变、不由运维选：`N42_ENABLE_MDNS=0`、`N42_ENABLE_DHT=0`、`N42_H2_IDENTIFY_PRIVATE=1`、`N42_NO_AUTO_CONNECT=1`，`--disable-discovery`，`--max-inbound-peers 0 --max-outbound-peers 0`，`--engine.persistence-threshold 0`，`--ipcdisable`。
- 2026-12-04 的取值（全部在一台主机上，仅供对照）：共识端口 30703，StarHub 端口 19703，监听 127.0.0.1，执行层 p2p 127.0.0.1:30713，RPC 127.0.0.1:20143，authrpc 127.0.0.1:20153。
- **新版本上 Profile 1 节点没有 IPC 接口。** 即使不传 `--ipcdisable` 也会自己关掉 IPC，并告警 `Profile 1: the IPC endpoint bypasses the committed-head RPC layer; IPC disabled`。`--ipcdisable` 照样留在命令里。运维工具一律用 127.0.0.1 上的 HTTP。
- 不加 `--ws`（2026-12-04 也没有用）。
- 设置 `N42_BASE_TIMEOUT_MS`、`N42_MAX_TIMEOUT_MS` 或其他影响共识的环境变量会被拒绝启动（旧版本同样）。
- `--rpc.forwarder` 会被拒绝启动；显式的 `--rpc.pending-block full` 会被拒绝启动。两者都不在命令里。
- 【待填：链 94 上线时 n42-26 的主机地址、端口、对端清单，由负责人定主机后运维给出（旧启动脚本绑定的是 127.0.0.1）】。
- 是否继续设置 `N42_STARHUB_PORT`（手机验证端口）：见第 14 节，由协调者决定。

### 8.4 更换 gov5 网络身份密钥（不变，仅在需要时）

1. 节点停着。
2. 把 `<数据目录>/network-keys` 移到一边（保持 0600）。
3. 启动节点，自动生成新密钥；或用 `--p2p.priv-key <文件>` 指定。
4. 从 `Node started external p2p server` 这行读出新地址。
5. 把新地址发给其他每个成员和跟随节点，它们更新对端清单后再启动。

网络身份密钥不是验证者密钥，不影响投票记录。

### 8.5 对端清单的规则（不变）

rs 和 n42-26 的每个验证者，静态对端清单里必须直接包含 gov5 验证者（位置 0）。所以 gov5 验证者先启动并通过第 9.3 节的核对。

## 9. 启动时会看到什么

### 9.1 第一个新块要等多久

- 停链时各节点处在超时中（密钥 0 和 3 最后签的是超时消息）。重启后要先凑齐超时证书才能进入下一个视图。
- 一模一样的超时重发会被 gossip 的去重缓存挡住（gov5 约 36 到 96 秒，n42-26 约 72 秒，rs 30 秒），直到 AM42 的专用传输做出来为止。
- 因此**第一个新块最长可能要约 3 分钟（链 94 的上限是 174 秒：n42-26 的密钥 3 存有连续超时次数 2，重启后第一个计时是 24 秒而不是 12 秒）**，从最后一个验证者启动算起。这只影响活性，不影响安全。
- 第一个计时器：gov5 和 n42-26 都是 12 秒 × 2^⌊c/2⌋，上限 60 秒，c 是这把密钥存的连续超时次数（第 7 节第 4 步记录的值）。c = 0 或 1 时是 12 秒，c = 2 或 3 时是 24 秒。rs 为 12 秒。
- 链 94 上：密钥 0（gov5）c = 1，第一个计时器 12 秒；密钥 1、2（rs）c = 0，12 秒；密钥 3（n42-26）c = 2，24 秒。所以上限是 24 + 2 × 60 + 30 = **174 秒**。c ≤ 1 或冷启动时上限是 12 + 2 × 60 + 30 = 162 秒。
- 重启后 gov5 约 11 到 12 秒后重发它存的超时消息（视图 14,741,096），之后每 12 秒一次；n42-26 启动时立即重发，之后每 12 秒一次。凑齐 3 个超时消息后进入视图 14,741,104，预计在这个视图上出第一个新块。
- mxup 在“超时中停下”（S0t）状态上实测的首块用时：从最后一个成员启动算起，2 秒（Ut）和约 9 到 13 秒（Ut2，rs 记约 9 秒，gov5 记约 13 秒），上限按公式 12 + 2 × 60 + 30 = 162 秒。“正常停下”（S0q）状态上是约 20 秒（Uq）和约 16 秒（Uq2）。mx7702b 的冷启动单元是 28 秒；所有密钥都停在超时中的两次重启是 20 秒和约 2 秒。
- **链 94 预计：最后一个验证者启动后约 15 到 30 秒出第一个新块，上限 174 秒。4 分钟内没有新块就按第 10 节中止。**

### 9.2 视图计时（AM45）

- genesis 写 6 秒 / 30 秒；三家实际用 **12 秒 / 60 秒**。genesis、genesis 哈希、共识配置摘要都不变，没有参数可调。
- 每家启动时打一次同样内容的日志，消息是 `HotStuff Profile-1 view timer`，五个字段：`genesisBaseTimeoutMs` 6000、`genesisMaxTimeoutMs` 30000、`blockIntervalMs` 8000、`baseTimeoutMs` 12000、`maxTimeoutMs` 60000。**`baseTimeoutMs` 不是 12000 就说明程序不对，停下。**
- 退避：12 / 24 / 48 / 60 秒。一个停掉的出块者要 12 秒（以前 6 秒）才交出视图。

### 9.3 每家的启动核对

**gov5 验证者（`log/n42.log`，按顺序）**
- `qmdb index loaded`（两次）
- `startup state fingerprint`，appliedNum = headNum = 14,704,593
- `hotstuff: recovering persisted state`
- `hotstuff: persisted consensus state agrees with the applied chain`，height = 14,704,593
- `hotstuff: engine restored to persisted state`
- `HotStuff Profile-1 view timer`，12000 / 60000
- `Node started external p2p server`
- 其他验证者上线后：`hotstuff: block committed`；轮到自己时 `hotstuff: proposal broadcast`
- **不得出现**：`range serving: committed head marker is not trustworthy`、`canonical head ran ahead of the executed chain`。出现任一条：停下并上报，不要继续启动 rs 和 n42-26。
- `eth_blockNumber` 等于最后一条提交日志的高度。

**gov5 跟随节点：** `P2P node initialized`、`Node started external p2p server`、`HotStuff Profile-1 view timer`；之后 `eth_blockNumber` 前进，哈希与验证者一致。

**rs：**
- 执行层 `eth_chainId` = 0x5e，`eth_blockNumber` = 14,704,593，哈希与第 1 节一致。
- 验证者日志（`h2_validator`，不是执行层的日志），按顺序（来自 mx7702b 单元 8 和 mxup 步骤 2，同一个程序）：

```
INFO n42.h2: HotStuff Profile-1 view timer genesisBaseTimeoutMs=6000 genesisMaxTimeoutMs=30000 blockIntervalMs=8000 baseTimeoutMs=12000 maxTimeoutMs=60000
validator    : index <1|2> of 4 (f = 1)
INFO n42.h2.store: restored view=<V> (persisted entry) persisted_entry=<V> consecutive_timeouts=0
state        : resuming at view <V> (last voted <V-1 或更低>)
vote floor   : <记录里的下限> (no vote at or below it)
entry cert   : journal enters <V>, highest signed <q>
cp1 anchor   : present, not used (the consensus journal decides the start)    （只有 m2；m1 没有这个文件）
view certs   : /rpc/view_cert/1 served to any peer, asked after an own Timeout
INFO n42::cl::timeout: AM42: announcing this node's view on entry view=<V>
WARN n42::cl::timeout: view timed out view=<V>      （出现一次是正常的：恢复的视图早已过期）
... COMMIT view=<..> block=0x...，然后 "sending vote to leader view=<..>"
```

- 链 94 上 V 应为视图 14,741,096，q 应为视图 14,741,089，`consecutive_timeouts=0`。
- 不出现 `cp1 anchor: REFUSED`、`journal missing`、任何 ERROR 或 panic。
- 实测：进程启动到第一次投票 1.8 到 15 秒。

**n42-26：**
- `HotStuff Profile-1 view timer`，12000 / 60000。
- `AM43: effective vote floor …`，显示的是记录里的值；**不得**出现 `none yet; collecting W0`（投票记录完好时不应出现）。
- `view entry journal …`，或一次告警 `unbacked (first upgrade, or a pin interlude)`（第一次升级出现一次可以接受）。
- `AM42: started with a stored view view=<V> consecutive_timeouts=<c>`，c 等于第 7 节记录的值。
- 不出现 `N42_DEFERRED_MISMATCH`、`REFUSE`、启动时的 `HeaderNotFound`。
- 刚启动时 `eth_blockNumber` 返回 -32002 `committed head not yet known, retry`，随后是已提交链头。

### 9.4 稳定状态和上线后的核对

- 稳定状态：**每 8 秒一个块，每个出块者一个任期出 8 个块，没有视图超时。** 10 分钟约 75 个块。区块时间戳间隔应为 8 秒；16 秒表示丢了一个出块时刻。
- mxup 新版本四节点全在线（N4）实测：10 分钟 75 个块（高度 413 到 488），四个验证者视图超时都是 0 次，块间隔中位 8 秒、p95 8 秒。
- 所有节点同一高度的区块哈希相同（四个验证者和跟随节点逐块比对）。
- 三家都在出块、都在投票。gov5 的票常常第 4 个到、不被计入证书，这是正常的；看它自己的日志 `deferred vote: … voting`。
- 没有 `N42_DEFERRED_MISMATCH`，没有坏块提示，没有双签提示。
- gov5 指标（`--pprof`，默认端口 6060）：`n42_evm_fused_view_hash_mismatch_total` 必须为 0，**非 0 立即上报**；`chain_commit_logs_dropped_blocks`、`chain_commit_logs_unreadable_blocks` 为 0。
- n42-26 只读核对：`eth_call {to: 0x0000000000000000000000000000000000000302, data: 0x01}` 在 `latest` 上返回 `0x`（空），说明去掉 `0x0302` 的改动生效。这是调用，不是交易。
- 日志查询：选一个已知有日志的区块 K，按 `address` 和按 `topics` 分别查 `[K,K]`，三家都应返回这条日志。

## 10. 中止和回退

**立即中止的条件（任何一条）**
- 日志出现 `N42_DEFERRED_MISMATCH`、坏块提示或双签提示。
- 两个节点在同一高度的哈希或状态根不同。
- 第 9.3 节 gov5 的两条禁止日志出现任一条。
- 任一节点的 `HotStuff Profile-1 view timer` 不是 12000 / 60000。
- 任一节点启动后链头不是 14,704,593（或之后的已提交块）。
- rs 出现 `cp1 anchor: REFUSED`；n42-26 在记录完好的情况下出现 `none yet; collecting W0`。
- gov5 融合校验计数非 0。

**等待上限**
- gov5 验证者启动后 5 分钟内接口不可用。
- 四个验证者都启动后 4 分钟内没有新块（链 94 的公式上限 174 秒加余量；实测 mxup 2 到 20 秒，mx7702b 冷启动 28 秒）。

**中止的做法（不变）：** 停下所有验证者（先 rs 和 n42-26，再 gov5），保留全部数据目录和日志，上报协调者。**不要重试，不要加下限，不要手工改任何文件，不要换回旧程序。**

**回退（最后手段，由协调者按整条链决定，尽量不按单个成员决定）**

mxup 4d 演练过一个 rs 成员的回退：下限守住，没有双签，回退期间链一直出块，回到新程序也通过。但回退后的旧 rs 用 6 秒计时，在 26 个视图里只在 1 个视图投了票。所以回退只保安全，几乎不贡献投票，只作最后手段。

1. 停下该成员的新程序（SIGTERM，等它退出）。
2. 从**新程序写过的数据目录**的投票记录里读出 q：**这把密钥在任何一次运行里（旧程序或新程序）签过的最高视图**，投票、提交投票、提案、超时都算。
   - 所有读取都在**没有任何进程打开该目录**时做，只读，不写任何东西。
   - n42-26：`consensus/vote_log.bin`（4 个小端 u64：投票、提交投票、超时、下限），取前三个的最大值，并与超时记录比对：
     ```
     python3 -I -c "import struct,sys;v=struct.unpack('<4Q',open(sys.argv[1],'rb').read(32));print('vote=%d commitvote=%d timeout=%d floor=%d q=%d'%(*v,max(v[:3])))" <成员目录>/node/consensus/vote_log.bin
     ```
   - rs：
     ```
     python3 -I /data/n42-build/audit-notes/devnet/mxup-votelog.py <成员目录>/consensus
     # 脚本 sha256 dfc1e0ecc4bd5a4f1e71a1d8795dff83a752441e43cbcedff6259fd8c9731acc，只读打开 vote-log.bin
     ```
     输出 `vote V commit/timeout C (record crc True); view W; c N`。q = max(V, C)，再与这个目录每一次运行的验证者日志里签过的最高视图（含提案和超时）比对，取大的。
   - gov5：
     ```
     n42-consensus-anchor --db <gov5 数据目录>/chaindata
     ```
     放行版本（3fc75ccb）的工具只打印 `lastVotedView` 和 `lastCommitVotedView`。另外两项从节点自己的日志读（自最后一次启动以来）：
     ```
     zgrep -ah '"hotstuff: recovering persisted state"' <数据目录>/log/n42.log* | tail -1
     #   从这一行取 highestTimeoutView 和 sealReservedView
     zgrep -ah -e '"msg":"view timed out' -e '"msg":"hotstuff: proposal broadcast"' -e '"msg":"deferred vote: block checked' <数据目录>/log/n42.log* \
       | grep -o '"view":[0-9]*' | cut -d: -f2 | sort -n | tail -1
     #   自那次启动以来签过的最高视图
     ```
     q = 以上各项的最大值。直接打印 `"q"` 的工具版本（363620a6）还没合并，不在放行版本里。
3. 把新数据目录移到一边保存，不删，也**绝不**用旧程序打开。
4. 放回冷备份。
5. 用旧程序在冷备份上启动，带投票下限 **F = ViewAfterTimeout(q+1)**（AM43；数值由协调者算出给出，不要自己估）。
   - gov5：`--consensus.vote-floor F`；rs：`--consensus.vote-floor F`；n42-26：`N42_CONSENSUS_VOTE_FLOOR=F`。
6. 回退期间等同于混合期：链不对外开放，只有运维的交易，不触及 `0x0302`，没有输入长度不等于 160 的 P256VERIFY。
7. 之后要回到新程序时：停下旧程序，从冷备份的投票记录读 q'（这把密钥在任何一次运行里签过的最高视图），把放在一边的新数据目录放回，用新程序带下限 F = ViewAfterTimeout(q'+1) 启动，然后按完整路径删掉用过的冷备份。

**一旦链上有了新块，就没有“回到 2026-12-04 的状态”这回事。** 任何带密钥的启动都必须从最新的已提交链头接着跑。

**旧主链：** 是否以及何时停旧主链不在本文范围内，由负责人决定。

## 11. 接入方须知：新版本上的查询接口

### 11.1 链头用哪个标签

| 客户端 | `latest` | `safe` / `finalized` |
|---|---|---|
| gov5 3fc75ccb | 已提交链头 | 有值（旧版本返回空）；通常为链头减一，从快照安装的节点在刚启动时为快照所在块 |
| rs c603986c0 | 日志接口里是已提交链头；**日志接口以外，在出块或正在追块的成员上可能比已提交链头多一个已有证书但未提交的块** | `safe` 是已提交的块，从不回退 |
| n42-26 104df49c | 已提交链头；启动时在确定之前返回 -32002，请重试 | 已提交的块 |

- **需要统一口径时用 `safe`。** 在 rs 上读已提交的块一律用 `safe`。
- 节点刚启动的一两秒里 `safe` / `finalized` 可能为空，接入方应重试。

### 11.2 日志

- **带过滤条件的日志查询（`address`、`topics`）现在是正确的。** 第 N 个块的日志按第 N+1 个区块头的摘要判断；区块头字段本身不变。
- `eth_subscribe("logs")`、`eth_newFilter` + `eth_getFilterChanges`、以 `latest` 结尾的 `eth_getLogs`：**只推送已提交的区块**，按顺序，每块一次，**从不出现 `removed: true`**。依赖 `removed: true` 处理重组的浏览器和索引器在本链上收不到这种事件。
- gov5 的 topic 过滤修好了。gov5 跟随节点现在也能订阅日志和轮询过滤器。
- n42-26 的 `4444 pruned history unavailable` 错误没有了。

剩下的限制：
- gov5：订阅不跨重启补发；新订阅只看到订阅之后提交的日志。经由回放、快照导入得到的区块没有事件，用 `eth_getLogs` 查。
- gov5：升级前的历史（日志索引标记以下）用有上限的收据扫描回答：每次最多 10,000 个块、10,000 条结果。快照安装的 gov5 节点对快照点以下的块返回 -32010，不返回空数组。
- rs：不带 `address` 和 `topics` 的日志查询仍由 reth 直接回答，`latest` 可能多一个未提交的块。需要准确时把 `toBlock` 显式设为 `safe` 的高度。
- 发现充值等关键用途，仍建议逐块取收据（`eth_getBlockReceipts`）在自己一侧过滤，作为对账。

### 11.3 其他

- n42-26 按区块号的 `eth_call`、`eth_estimateGas`、`eth_createAccessList`、`debug_traceCall`、`trace_call` 已修好。
- gov5 的 `eth_getRawTransactionByHash` 现在返回标准的 EIP-2718 编码。
- n42-26 上 `pending` 区块是空的，`pending` 状态读取等于 `latest`。出块者上 `pending` 可能短暂建在未提交的 N+1 上。
- gov5 新增 `--rpc.maxfilters`（默认 10000）：达到上限时新建过滤器返回 `too many filters installed`。
- gov5 的 `newHeads` 和 `eth_newBlockFilter` 不再跳块（最多补 1,024 个）；`minedBlock` 订阅有上限，读得慢的客户端会被断开。
- **本链不可打包的交易，现在提交时直接拒绝**，错误码 -32000，报错文本固定为三条之一：
  - `self-sponsored authorization is not includable on Profile 1`（账户在自己的交易里给自己做 7702 委托）
  - `legacy transaction without chain id is not includable on Profile 1`（不带链 ID 的旧式交易）
  - `sender with code or delegation is not includable on Profile 1`（发送者已有代码或委托）
  规则本身不变：委托必须由另一个发送者的交易携带；带委托的账户不能自己发交易，要恢复需由另一个发送者把它重新委托到零地址。账户获得委托时，它在池里的交易会被移除。
- `eth_getTransactionCount(addr, "pending")` = 最新状态的 nonce + 该发送者自己在池里连续的交易数（三家口径一致）。

## 12. 验证者丢失数据目录后的恢复（不变）

全新的数据目录没有投票记录。**签过名的验证者密钥绝不能不加保护地启动。** 只能二选一：

- (a) 运维给出投票下限，必须严格高于这把密钥签过的最高视图（投票、超时、提案、区块签名都算），按 AM43 由协调者给出；
- (b) 不给下限：节点先弃权，只发超时，直到从其他成员的回复里得到下限。4 个验证者时需要另外三个全部在线。

不带密钥的跟随节点可以不带下限。数据从最新的状态导出包导入全新目录，再追块到链头。从快照冷启动的节点要等至少 f+1 个对端（4 个验证者时为 2 个）通告同一链头才开始拉块，刚启动时停在快照高度属于正常。**不要手工修改任何日志或记录文件。**

**带密钥的成员从导出包冷启动（最后手段）的限制：**
- **不支持全部带密钥的成员同时从导出包冷启动。** 导出包只含导出点 P 的状态和 P+1 的区块头及证书，不含 P+1 的区块体；必须有至少一个持有导出点之后全部区块的节点（gov5 验证者和 gov5 跟随节点，用自己原有的数据目录）先启动，其余成员从它拉取尾部区块。
- **禁止让达到法定数量的成员从低于已提交链头的导出包冷启动。** 这样会在已提交的高度上重新出块，改写已提交的历史；投票下限只防双签，防不了这一点。
- 导出包必须从**运行中**的节点导出（已停下的节点没有 P+1 的区块头和证书，导不出可用的包），并且导出后尽快使用：要重建的成员停机越晚于导出点，下限 F 比导出包的视图 q 高得越多，首次出块约需 (F−q)/8 × 60 秒。
- 从导出包启动的节点在自己第一次新提交之前，不要对外提供查询接口（此期间导出点区块查不到或返回空内容，rs 有问题单）。
- 联合测试实测（2026-12-07）：gov5 验证者和跟随节点保持运行，rs 和 n42-26 从运行中跟随节点导出的包冷启动，最后一个成员启动后 28 秒首次新提交（上限 162 秒），尾部区块哈希与停机前一致。
- 全体成员同时启动后，第一个任期可能空过（约 12 秒），属已知现象，之后恢复每 8 秒出块。

## 13. 仍然有效的规则和数字

- 区块 gas 上限 30,000,000，一个块最多约 1,428 笔普通转账。
- 不得降级程序（第 7 节）。
- 4 个验证者里已经有一个不在线时，不做计划内的停机，不重启、不清空任何其他验证者。
- 停任何验证者之前，确认另外三个都在投票（gov5 看它自己的日志）。
- 滚动重启时一次只重启一个，等它恢复投票再动下一个。重启的验证者如果在提案到达前进入视图，会放弃该视图的投票。
- 回放工具的收尾区块选项（`--p1-tail-bundle`）绝不在链 94 的输出上使用。
- gov5 节点关停时如果正在导入，可能打一条坏块日志，这是已知问题，不是数据损坏；以重启后的核对为准。

## 14. 已知的限制和跟踪事项

**旧手册 §18 各条在新版本上的状态**

| 旧手册 §18 的条目 | 新版本 |
|---|---|
| 视图超时 6 秒、每块一次超时 | **已解决**（AM45，12 / 60 秒，任期出满 8 块） |
| rs 冷启动以 `cp1 anchor` 判定 | 仍有效，但只用于重新导入；原地升级不涉及 |
| gov5 票数偏低 | 仍有效，正常现象 |
| 8 秒出块时刻，16 秒表示丢时刻 | 仍有效 |
| 快照冷启动要 f+1 个对端 | 仍有效（第 12 节） |
| 重启时放弃进行中视图的投票 | 仍有效（第 13 节） |
| 收尾区块选项 | 仍有效（第 13 节） |
| 各家链头标签不一致 | **大部分解决**；rs 在日志接口外的 `latest` 仍可能超前一个块（第 11.1 节） |
| n42-26 按区块号模拟调用失败 | **已解决** |
| gov5 冷数据存储 | **已解决**：Profile 1 上开启会被拒绝启动 |
| gov5 原始交易非标准编码 | **已解决**；gov5 重启后池里未打包的类型 4 交易可能丢失，发送方重发即可（仍开放） |
| 手机验证不可用 | **仍不可用**，不要对外承诺 |
| 7702 交易拿到哈希却永不打包 | **已解决**：提交时拒绝（第 11.3 节）；gov5 仍会把被拒绝的交易转发给对端（已接受的缺口） |
| 带过滤的日志查询漏日志 | **已解决**（第 11.2 节），剩余限制见第 11.2 节 |
| gov5 验证者 `--ws` 风险 | 风险已降（订阅有上限、发送不再阻塞），**规则保留**：验证者不开 `--ws`，`eth` 不对外绑定 |

**仍然存在的限制**
- 一模一样的超时重发被 gossip 去重缓存挡住，最长约 96 秒；AM42 专用传输是下一阶段的第一项工作。
- 一个停掉的出块者要 12 秒才交出视图。
- 手机验证在 Profile 1 上不可用（手机端用错的链规则，区块头无法解码）。n42-26 是否继续绑定 StarHub 端口（`N42_STARHUB_PORT`，手机验证用）：协调者决定：这次不对外开放，防火墙不放行该端口；按第 8.3 节的启动命令启动，不为它改命令。手机验证恢复后再开放。。
- 全体成员同时启动后，第一个任期可能空过（约 12 秒）。
- n42-26 追块刚结束时可能有一张票不投（只少投票，不会投错；mx7702b 视图 816，丢了一个视图 12 秒）。下一个版本修复。
- 新加入的成员通过 gossip 收齐法定票数的情形没有测到。
- gov5 静态跳转融合保持开启，带哈希校验；计数非 0 要上报。
- gov5 的 Falcon-512 验证可伪造：不要启用 `PQPrecompilesTime`。
- P256VERIFY：从 genesis 用新程序重新同步时，如果历史上有内部调用以非 160 字节输入调用过 `0x100`，结果可能不同；已扫描的 14,700,762 个块里没有顶层交易调用它（内部调用没有扫描）。
- n42-26 的 IPC 关掉是临时做法；后续让 IPC 走同一层中间件。
- 视图计时以进入视图为起点，不以出块时刻为起点：跟踪中，不在本次。
- 7 个验证者、验证者集合更换：不在 Profile 1 上做。

## 15. 只能由负责人决定的事

1. 最终放行：在 mx7702b 和 mxup 都通过、三家确认程序校验值之后。
2. 主机：在哪几台主机上跑，是否继续用构建机。
3. 维护窗口的时间。
4. 是否把密钥搬离构建机，以及由谁、何时搬。
5. 是否以及何时停旧主链。
6. 链何时对外开放（协调者确认所有成员已在新版本上之后）。
7. 冷备份保留几天（第 7 节第 9 步）。

由协调者决定：窗口内的启动时限（第 7 节第 6 步）；n42-26 是否继续绑定 StarHub 端口（第 14 节）。各主机的地址、端口、对端清单在负责人定下主机后由运维给出（第 8 节）。

## 16. 测试记录

| 测试 | 内容 | 结果 |
|---|---|---|
| 旧版本上的全部记录 | 见旧手册 §10 | 通过（2026-12-04） |
| mx7702b | 三家新版本混合出块，7702 等规则 | 通过（2026-12-07）。单元 3 按设计作废，由 3b' 替代并通过。`0x0302` 和 P256VERIFY（`0x100`）的调用在五个接口上收据和状态根一致。最终链头高度 964 一致。视图 816 丢一个视图（12 秒），不影响安全 |
| mxup 步骤 2 | 新程序原地启动，记录完好，不带下限（S0q、S0t 两种停止状态） | 通过。首块用时：S0t 2 秒和约 9 到 13 秒（上限 162 秒），S0q 约 20 秒和约 16 秒（上限 90 秒）。没有双签 |
| mxup 步骤 3 | 标签、日志查询、按区块号调用、重启、SIGKILL | 通过。带过滤的日志查询各接口正好 1 条；按区块号调用正确；按投票记录重启后 7 到 14 秒恢复投票（上限 30 秒）；SIGKILL 后约 7 秒恢复投票（上限 60 秒） |
| mxup 步骤 4 | 各家分批升级的分支 | 全部通过：Ut、Uq、Xrs、X26、Xgov5，以及 gov5 换成 3fc75ccb 后重跑的 Ut2、Uq2、Xrs2、X262。每次换程序后 6 秒内恢复投票，链不停，没有双签 |
| mxup 4b | 稳定节奏 N4 / N3 对比旧版本 O4 / O3 | 通过。N4：10 分钟 75 块，超时 0 次，p95 8 秒。N3（停一个成员）：72 块，在线成员各 3 次超时，p95 8 秒；O3 是 20 块、p95 32 秒（旧版本 O4：10 分钟 75 块，每成员 75 次超时） |
| mxup 4c | 旧 n42-26 与新版本混合时调用 `0x0302` 的分歧 | 出现预期的分歧。`0x0302` 调用在高度 373 打包；旧 n42-26 自己算出的状态根不同，拒绝高度 374，停在高度 373，没有分叉、没有投票。三个新版本成员继续出块（预期会分歧） |
| mxup 4d | 单个成员回退到冷备份加下限 | 通过：下限守住，没有双签，链一直出块，回到新程序也通过。但回退后的旧 rs 用 6 秒计时，26 个视图里只在 1 个投了票，只作最后手段 |

## 17. 没有实测过的部分

- 把数据目录、密钥搬到其他主机后启动（所有演练都在一台机器上）。
- 跨主机、跨地域网络延迟下的表现。
- 在链 94 的真实数据目录上原地升级（mxup 用的是测试链 4352 和测试密钥）。
- 旧程序在新程序写过的目录上启动：没有测，也不允许。

建议正式上线前，在目标主机上先做一次**不带任何验证者密钥**的预演：只启动 gov5 跟随节点副本（新程序），核对链头和计时日志。**不要启动任何验证者数据目录的副本**，它们带着密钥，启动就会签名。

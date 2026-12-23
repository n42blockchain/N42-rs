> **Superseded. Do not use this document for the cutover: the operators have the manual in force from the coordinator.**
> **本手册已作废，不得用于切换上线：现行手册由协调方交给运维。**

# 链 94（7 个验证者）上线：运维手册

> 状态：待运维填写和负责人决定的版本，写于 2026-12-09，依据 mxrp 路径 2 上线演练（2026-12-09 通过）和三个正式启动脚本的完整空跑（mxam46 cell L，2026-12-09，修掉 26 个问题后通过）。
> 标 【运维填写：…】 的地方由运维定（负责人：“由运维定”）。标 【待填：…】 的地方是来源里没有的数值或命令，由括号里写的人给出。标 【待负责人决定】 的地方要等负责人拍板。
> 这些项没填完、负责人没下令之前，不得按本手册执行。
>
> 来源（只读）：`/data/n42-build/mxrp/CUTOVER-STEPS.md`（三家写的演练步骤），`/data/n42-build/mxrp/KEY-VIEWS.md`（每把密钥签过的最高视图），`/data/n42-build/mxrp/PLAN.md`，`/data/n42-build/mxrp/record.txt`，gov5 演练脚本 `/data/blockchain/gov5-work/p1mixed/mxrp/cut.sh`，以及旧草案 `OPERATORS_CHAIN94_CUTOVER_V2_DRAFT.md`（4 节点，只取与节点数无关的部分）。
>
> 本手册取代 `OPERATORS_CHAIN94_CUTOVER_V2_DRAFT.md`。旧草案的计时说明（6000/30000、AM45 抬高、174 秒上限）**不适用于本链**。

---

> N7 单元通过（PASS），2026-12-10，结果 `/data/n42-build/mxpin2/N7-RESULTS.md`，sha256 0e99316b8d4bd203549e3ab9f459d98384773202998c556a3e218f6d6fead1db。

## 运维交接清单（一页）

**运维要填的 15 项**（详见第 16 节）
1. 每个成员的主机、运维人（第 2 节）
2. 窗口日期和开始时间（第 2 节）
3. 做法 A 中预备结束到窗口的间隔（第 7.1 节）
4. 密钥和 genesis 搬到主机：谁、何时、什么渠道（第 2 节）
5. 汇总的对端清单：地址、p2p 端口、对端标识（第 5 节）
6. 端口表，包括 n42-26 `P_HUB` 和挡住它的防火墙规则（第 6 节第 8 项）
7. 数据目录位置：gov5 `ROOT`、rs `N7_ROOT`、n42-26 `DIR`（第 8 节）
8. 状态包传输渠道和用时（第 7.1 节，G6）
9. gov5 主机文件系统（reflink）和空闲空间（第 6 节第 7 项）
10. 跨主机冒烟测试的记录（第 6 节第 0 项）
11. 正式主机上不启动检查的输出（第 6 节第 0c 项）
12. 逐块比对时读 7 个 RPC 的做法（第 10 节）
13. 对外接口：rs 和 gov5 跟随节点怎么暴露、地址（第 2、11 节）
14. n42-26 密钥若带 `0x`：不带 `0x` 的副本放在哪里（第 3 节）
15. 全部成员和跟随节点共识 p2p 端口的防火墙规则：只对本链成员和跟随节点的地址开放；修复版本上线前不接受外部节点的 p2p 连接（第 14 节）

**负责人要决定的 3 项**
1. 做法 A（预备阶段在窗口之前）还是做法 B（第 7 节）。
2. rs、n42-26 演练目录和原始交易文件的删除范围（第 6.2 节）。
3. 最终放行；链何时对外开放。

**三家的待填项已全部填完**（2026-12-09）：三个启动脚本和 gov5 的 hotstuff-inspect 工具都已按第 3 节的 sha256 冻结；改完后三家在真实输入上的不启动检查都已重跑通过（第 6 节第 0c 项）。

**四条必须遵守的规则**（启动脚本查不到，第 0 节）
1. 没收到 gov5 书面的 “密钥 2–6 已停并已封存”（带每把密钥的 maxviews 值）之前，rs 和 n42-26 不导入、不启动。只从日志得出的 maxviews 值不接受；`maxviews` 失败时交接停止，密钥 2–6 在任何地方都不启动。
2. 对端标识一生成就把对端行发给其他运维；全部对端行配好之前，任何成员都不启动。
3. 上线时绝不设置 `N7_TEST_FLOOR_MIN`；日志里出现 `WARNING: N7_TEST_FLOOR_MIN` 就停下。
4. gov5 要再启动密钥 2–6 之前，上次运行它的那一家（rs 或 n42-26）先书面确认 “已停，没有进程，端口已关” 并报最高 VIEW；新下限高于每个报上来的 VIEW。

**准备阶段检查的顺序**（第 6 节，G0）
1. 在每台主机上核对程序和启动脚本的 sha256（第 3 节）。
2. 读 `KEY-VIEWS.md`：`MAX_SIGNED_VIEW` 应为 14743490，F_live = 14743496。
3. 每台主机确认没有进程持有 n7 密钥（书面），`N7_TEST_FLOOR_MIN` 没有设置。
4. t-final-nowit 只读核对大小和修改时间（回退时核对 t-final，第 6 节第 4 项）。
5. 跨主机冒烟测试（测试密钥、测试 genesis）。
6. 生成对端标识：rs `node.key` 两行命令，n42-26 `p2pid`，gov5 在 G1 `init`（只发节点 0、1 的行）；互发对端行，配好对端文件。
7. 不启动检查：rs `check <i> 14743496` / `14743490`；n42-26 `dry`（先 `p2pid`）；gov5 `check all 14743496` / `14743490`，`init` 之后再跑一次 `check all`。
8. 充值账户 nonce 预期 6,755,904；端口、磁盘、内存、时钟。
9. 都通过后，按负责人决定的做法进入第 8 节 G1。

---

## 0. 一页摘要

**上线什么**
- 链 94，7 个验证者，HotStuff-2。法定数量 5（n = 7，容忍 2 个出错）。
- 三个独立客户端：gov5（Go）占位置 0、1，另有一个不带密钥的跟随节点；rs 占位置 2、3、4；n42-26 占位置 5、6。
- 起点数据：gov5 对旧主链的回放输出去掉 BlockWitness 表后的副本 `/data/blockchain/gov5-work/replayp1/n7h/t-final-nowit`（负责人 2026-12-10 决定；n42-52 技术验收）。53 GiB（`mdbx.dat` 56,908,316,672 字节），链头 **HEIGHT 14,741,720**，genesis 哈希 0x359df452…9670。出块间隔 8000 毫秒，超时 12000 / 60000 毫秒，任期 8。
- **去掉见证表的起点（2026-12-10）**：t-final-nowit 与 t-final 只差 BlockWitness 表（14,741,720 行 → 0 行，表还在、为空）。其余 80 张表逐表行数和内容哈希相同，共识记录（VIEW 14,741,721，锁定和提交的 QC 14,741,720）、链头哈希和状态根相同；上线版本 3fc75ccb 运行时不读也不写这张表。证据：`/data/n42-build/release-chain94/nowit/`（文件哈希 `nowit-evidence.sha256`）。上线前**没有**在 t-final-nowit 上演练过 G4 导出状态包和成员出块（N7 是在完整的 t-final 副本上通过的）；做过的是不带密钥的上线版本启动和重启（RPC 链头 14,741,720，0 个错误）和启动脚本的不启动检查（`check all 14743496` 35 PASS、7 SKIPPED、0 FAIL；`check all 14743490` 拒绝；输出 `nowit/nostart-check-nowit.txt`）。
- **回退**：完整的 t-final 在上线期间留在原处不动。如果 gov5 成员在 t-final-nowit 上启动、出块或 G4 导出出现任何异常：用启动脚本的 `stop` 停掉 gov5 成员（第 3 节，核对过的停止），删掉它们的数据目录前先按惯例归档日志，然后用同一个启动脚本、只把 `SRC` 换回 `/data/blockchain/gov5-work/replayp1/n7h/t-final`，从 `init` 重新做 gov5 部分；下限规则不变（已签过的 VIEW 都在 KEY-VIEWS.md 里，`check` 会按新的 MAX_SIGNED_VIEW 拒绝过低的下限）。
- 计时就是 genesis 里的值：基础超时 12000 ≥ 1.5 × 8000，所以有效计时等于 genesis 值，没有任何抬高。

**版本（最终版本）**

| 客户端 | 版本 |
|---|---|
| gov5 | 3fc75ccb63696e0a33a8e930f1e267c1a562dff0 |
| rs | c603986c0d7a150e711620db60f6d67408d6e816 |
| n42-26 | 675a94485935dbe00e37122b10b84b7c55a65cac |

**两种做法（两种都写在本手册里）**

| 做法 | 内容 | 运维窗口里要等多久 |
|---|---|---|
| A：预备阶段 【待负责人决定】 | 走到下限、出头几个块、导出状态包，都在窗口之前做完。窗口里只做交接。 | 约 3 分钟（演练实测交接停顿 173 秒） |
| B：不做预备 | 全部在窗口里做。 | 约 3 小时 50 分钟走到下限，加约 2 分钟出块和导出，加约 3 分钟交接 |

两种做法里，gov5 的主机从 G1 到 G6 都持有全部 7 把密钥文件（7 个 gov5 进程，每个一把）；交接前停掉 2–6 并删掉它们的密钥文件。A 的不同在于这一段在窗口之前做，链从导出到交接一直停着，可能停几个小时（第 15 节：没测过）。A 要负责人决定。

**前提（协调者加）：先做跨主机冒烟测试**
- 到目前为止，所有测试都在一台机器上跑，所有端口都在本地地址上。跨主机运行从没测过。
- 正式窗口之前，运维在真实主机之间做一次冒烟测试，用**测试密钥和测试 genesis**。绝不用 7 把正式密钥，绝不用正式数据。
- 要求：7 个成员连上；出块 10 分钟；重启一次。见第 6 节第 0 项。
- 启动脚本演练（mxam46 LAUNCHER-DRYRUN）：2026-12-09 在测试链上**通过**，前提是修完 25 个问题（第 6 节第 0b 项）。它没覆盖：链 94 大小的状态包、分开的主机、改过的启动脚本跑在正式输入上。最后这一项由第 6 节第 0c 项补：三家各用正式输入跑一次不启动任何东西的检查，构建机上已做过（2026-12-09，三家都按要求接受 14742944、拒绝 14742938），运维在正式主机上再做一遍。
- （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
- gov5 已在新值上重跑：`check all 14743496` rc 0（35 PASS、7 SKIPPED、0 FAIL），`check all 14743490` 拒绝；输出 /data/n42-build/mxpin2/N7-archive/nostart-check-45154b60.txt。
- rs：rs 已在新值上重跑（启动脚本未改，sha256 272124526c14a62d616b3c301a1c0f47c728e98e6647c288ee612640cb214a9b，`FLOOR_MIN` 仍是 14742944，`peers.txt` 未改；`N7_MAXV` 用 /data/n42-build/mxpin2n7-rs/records/maxv-n7-final.txt，sha256 c8622d96193d35214a7e6b71f33f1834f2be29eb63b8bd05c872792c9d79cdfa，内容 `2|3|4 14743490`，旧的 maxv.txt 已作废）：成员 2、3、4 都是 `check 14743496` PASS（`floor=14743496 max_signed=14743490`），`check 14743490` REFUSE（`floor 14743490 not above MAX_SIGNED_VIEW 14743490 of key <i>`，退出码 2），`N7_TEST_FLOOR_MIN=1` REFUSE（chain 94，退出码 2）。输出 /data/n42-build/mxpin2n7-rs/records/N7-launcher-rerun-final.txt，sha256 a00ff55839f17fb6de0fda1d740300dff312e9a238245ea7eb20a48dcc375c4e。
- n42-26 已在新值上重跑（冻结脚本 b503ec2c…48ab）：`p2pid` 通过；`dry` FLOOR=14743490 → REFUSE（`FLOOR '14743490' below the n7 minimum 14743491`）；`dry` FLOOR=14743496 → `checks ok; minfloor 14743491`；设 `N7_TEST_FLOOR_MIN` 且 genesis 链号为 94 → REFUSE（`N7_TEST_FLOOR_MIN on chain 94`）。输出 /data/n42-build/mxpin2/launcher-check-final/out.txt，sha256 7fa13d9a3e3517bd03c80023958340f1c036f9849b5f74e478a1f17a25a2b350。

**启动脚本查不到的四条规则（必须遵守）**
1. **gov5 发出书面确认 “密钥 2–6 已停并已封存”，并带上每把密钥的 MAX_SIGNED_VIEW 之前，rs 和 n42-26 什么都不启动**（包括 `init` 之后的 `start`）。脚本的 “密钥在用” 和 “gov5 预备端口” 两道门槛只看得到同一台主机（第 8 节 G6、H1）。每把密钥的值由 gov5 `maxviews` 给出（最高 VIEW + 1，含离线读出的投票记录）；**只从日志得出的值不接受，`maxviews` 失败时交接停止，密钥 2–6 在任何地方都不启动。**
2. **`init` / `p2pid` 之后，每个运维把自己成员的对端行发给其他运维；所有对端行配好之前，任何成员都不启动**（第 5 节）。
3. **`N7_TEST_FLOOR_MIN` 只用于测试链演练，上线时绝不设置**（第 6 节第 11 项）。设了它，rs 和 n42-26 的脚本每次运行都打印一行 `WARNING: N7_TEST_FLOOR_MIN=…`，genesis 链号是 94 时拒绝。**上线时任何日志里出现这行 WARNING，立即停下。**
4. **gov5 要为密钥 2–6 再启动任何东西之前（`start`、`restart`、`refloor`，包括中止和重来），上次运行这把密钥的那一家（2–4 是 rs，5–6 是 n42-26）必须先书面确认 “已停，没有进程，端口已关”，并给出这把密钥签过的最高 VIEW；新的下限必须高于每一个报上来的 VIEW。** 即使在同一台主机上，三家的 “密钥在用” 门槛也互相看不全（演练里 gov5 的门槛没看到 n42-26 正在运行的密钥 5、6 的副本）。这条和规则 1 对称（第 12 节）。

**时限（协调者决定）**
- 走下限：预期约 231 张超时证书（算法见第 7 节），约 3 小时 50 分钟。VIEW 约每 60 秒升 8（每个 200 的倍数处只升 1）。
  - 10 分钟没有新证书：不要重启任何进程。查对端，然后上报协调者（第 8 节 G3）。
  - 第 7 个成员启动后 4 小时 35 分钟，仍没有下限以上的提交：停下，按第 12 节 “中止和重来” 做。
- 交接：预期停顿约 3 分钟（演练实测 173 秒）。交出状态包后 10 分钟仍没有提交：不要重新启动任何已停的 gov5 进程。查下限和对端，然后上报（第 8 节 H4）。

**为什么要等约 3 小时 50 分钟**
- 7 把密钥沿用（负责人决定）。它们在测试里签到过 **VIEW 14,743,490**。
- 所以每个成员启动时都带投票下限 **F_live = VIEW 14,743,496**（或更高）。
- 从 t-final 出发，当前视图是 **VIEW 14,741,721**。链要靠超时证书一步步走到下限：每张证书前进 8 个视图（走到 200 的倍数处只进 1），每张约 60 秒。从 VIEW 14,741,721 到 VIEW 14,743,496 共 1,775 个视图，约 231 张，约 3 小时 50 分钟（N7 实测每张约 60 秒，第 7 节）。这期间不出块。**这是安全的，也是预期的。**

**绝不能发生的五件事**
1. 一把密钥同时在两个进程里运行。任何时刻，一把密钥只在一个进程里。
2. 用更低的下限启动，或不带下限启动一个签过名的密钥（包括从旧副本、冷备份恢复）。
3. 使用 `--p1-tail-bundle`。
4. 把演练的数据目录、状态包或原始交易复制到生产，或带离构建机。
5. 在 7 个成员全部运行、验收通过之前，对公众开放这条链（包括 n42-26 的任何对外 RPC）。

---

## 1. 读数约定

- **HEIGHT（高度）**：链上第几个块。**VIEW（视图）**：共识轮次，超时会跳过。两者都在 1474 万附近，不要混淆。本手册每个数都标明是哪一种。
- **投票下限 F** 是一个 VIEW。低于 F：可以签超时消息；**不能**签投票、提交投票、提案。
- **P**：状态包的导出点，是 HEIGHT。演练中 P = HEIGHT 14,741,725。
- **q**：本手册里 q 一律是一个 VIEW，即状态包里锚定证书（anchor CommitQC）的 VIEW。演练中 q = VIEW 14,742,589。高度一律写作 HEIGHT（例如导出点 P），从不写作 q。
  - 读来源时注意：gov5 演练记录里的 “q=14,741,725” 是 HEIGHT（就是 P），不是本手册的 q。rs 和 n42-26 日志里的 `cp1_q=Some(q)`、`anchor CommitQC of view <q>` 是 VIEW，与本手册一致。**算下限时只用 VIEW。**
- **VAT(x)**：AM43 的 ViewAfterTimeout，ViewAfterTimeout(x) = min(W, B)，W = (x/8+1)*8，B = ((x-1)/200+1)*200+1；除了 200 的倍数处（只 +1），结果是任期 8 的倍数。F_live = 比 MAX_SIGNED_VIEW 大的最小的 8 的倍数。VAT(q+1) 由 rs / n42-26 的导入工具算出，**不要手算**。
- **MAX_SIGNED_VIEW**：`/data/n42-build/mxrp/KEY-VIEWS.md` 里机器可读的那一行，是全部 7 把密钥在所有运行中签过的最高 VIEW（投票、提交投票、提案、超时都算）。每次停机后都要抬高。
  - rs 和 n42-26 的启动脚本另外读这个值：rs 读 `N7_MAXV` 文件（每把密钥一行，`<序号> <这把密钥签过的最高 VIEW>`），n42-26 读环境变量 `MAX_SIGNED_VIEW`（协调者公布的值）。`KEY-VIEWS.md` 一抬高，这两处同时改。

## 2. 上线形态

| 位置 | 客户端 | 密钥文件（只写路径，不打开、不打印） | 主机 | 运维人 |
|---|---|---|---|---|
| 0 | gov5 | `~/.n42-secrets/replay-p1/validator-bls-secrets-n7.json` 第 0 项（启动脚本的 `KEYS`；也可以用 `KEYDIR` 指向放 `member<i>.key` 的目录） | 【运维填写：主机】 | 【运维填写：人】 |
| 1 | gov5 | 同上，第 1 项 | 【运维填写：主机】 | 【运维填写：人】 |
| 无 | gov5 跟随节点 | 无密钥 | 【运维填写：主机】 | 【运维填写：人】 |
| 2、3、4 | rs | `~/.n42-secrets/mx7/idx<i>/member<i>.key`（启动脚本的 `N7_KEYDIR` 就是这把密钥所在的目录） | 【运维填写：主机】 | 【运维填写：人】 |
| 5、6 | n42-26 | `~/.n42-secrets/mx7/idx5/member5.key`、`idx6/member6.key`（启动脚本的 `KEY`；必须是 64 位不带 `0x` 的十六进制，见第 3 节） | 【运维填写：主机】 | 【运维填写：人】 |

- genesis：`~/.n42-secrets/replay-p1/p1-genesis-n7h-t12-secret.json`（链号 94，7 个验证者，哈希 0x359df452…9670）。原地读取，不打印。
- 密钥和 genesis 从构建机搬到各主机：【运维填写：谁、何时、经什么渠道搬】。任何人不得把密钥、种子、充值账户（funder）密钥放进仓库、消息、日志或工单。
- 窗口时间：【运维填写：日期和开始时间】。
- **gov5 跟随节点（不带密钥）**：从状态包起，不从 t-final 副本起。演练路径 2 没跑跟随节点；mx7（2026-12-05，同一版本系列）跑过：从状态包导入 54 秒，然后按区间同步。
  - 状态包导出（第 8 节 G4）以后随时可以起，不在窗口的关键路径上。
  - 命令（环境变量同第 8 节 G1）：

```
BUNDLE=<状态包目录> /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh follower-init
# 实际运行：n42-3fc75ccb init-snapshot --chain private --profile n42 --data.dir <ROOT>/follower --bundle <状态包目录> <genesis>
/data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh follower-start
# 跟随节点的 keystore 里有任何密钥就拒绝启动；不需要下限（它不签任何东西）
# 端口默认：TCP 30749、UDP 30849、HTTP 20189（只绑 127.0.0.1）
```

  - 核对：它的链头跟着节点 0 走（`eth_blockNumber`）。
  - 对外接口（验收通过后才开，第 11 节）：HTTP 只绑 127.0.0.1，对外怎么暴露 【运维填写】。

## 3. 程序和校验值

| 客户端 | 文件 | sha256 |
|---|---|---|
| gov5 | `/data/n42-build/release-chain94/gov5/n42-3fc75ccb` | 06807419019e857be5ae1d31523ba1503ef2f7a228a3e2e483cda858a91dad82 |
| gov5 | `/data/n42-build/release-chain94/gov5/n42-reth-state-dump-3fc75ccb`（导出状态包） | aa60629bf0ccd207a4e862cbc02faa9fbcbb18157cb7e8e03840c05a627594d6 |
| rs | `/data/n42-build/bin-rs-c603986/n42` | fe0fe94dbc4b4b0fc0b8ccd04cf14512b60232653a8bb97f45320d73a1a8dd79 |
| rs | `/data/n42-build/bin-rs-c603986/h2_validator` | 7934a36f88e7e1ed38e61478715675535c36f3d0a444b728e27dc1d19634100d |
| rs | `/data/n42-build/bin-rs-c603986/n42-init-snapshot` | 3b2787febb905f1e8ad4aaa8ae3de14ac3fc1a757d7fe13c7651851e274c4b17 |
| n42-26 | `/data/n42-build/bin-pin-675a9448/n42-node-pin-675a9448` | ce22684642ed0dce4b30523611c0229403db1eee02dbad6613d830bb92d005d9 |
| n42-26 | `/data/n42-build/bin-pin-675a9448/n42-init-snapshot-pin-675a9448` | 69edaed1c73ebc8a529d11486d49bfb57351e4a01ad5f9affb93bad5a196bd4d |

核对：

```
cd /data/n42-build/bin-rs-c603986 && sha256sum -c SHA256SUMS
cd /data/n42-build/bin-pin-675a9448 && sha256sum -c SHA256SUMS
sha256sum /data/n42-build/release-chain94/gov5/n42-3fc75ccb /data/n42-build/release-chain94/gov5/n42-reth-state-dump-3fc75ccb
```

- gov5 的两个文件是 2026-12-09 从 `/data/blockchain/gov5-work/p1mixed/bin` 复制的（字节相同）。`release-chain94/SHA256SUMS` 还没列它们，所以直接用 `sha256sum` 对上表。gov5 启动脚本每次运行前自己核对节点程序的 sha256，`export` 前核对导出工具的 sha256。

- 搬到其他主机后，在目标主机上再核对一次。
- **一律复制上表的文件，不要自己重新编译。** 三家的编译都不保证逐字节可复现。编译命令只用于审计：

```
# gov5（go1.26.8 linux/amd64；与 make n42 的结果不逐字节相同）
git checkout 3fc75ccb
GOTOOLCHAIN=local CGO_ENABLED=1 go build -p 8 -tags nosqlite,noboltdb -o n42 ./cmd/n42

# n42-26（Rust 1.97.1；../reth 必须是干净的适配源码 1243a618）
git -C <工作树> rev-parse HEAD          # 必须是 675a9448…
git -C <工作树> status --porcelain      # 必须为空
bash <工作树>/scripts/check-reth-source.sh <reth 源码>
cargo build --release --locked -p n42-node-bin --bin n42-node --bin n42-init-snapshot

# rs（分两次编译；产物在 target/release/ 和 target/release/examples/）
git -C <工作树> checkout --detach c603986c0d7a150e711620db60f6d67408d6e816
cargo build --release -p n42 --bin n42 --bin n42-init-snapshot
cargo build --release -p n42-h2-node --example h2_validator --example h2_keygen
```

**启动脚本（launcher）**
- 演练用的启动脚本：gov5 `/data/blockchain/gov5-work/p1mixed/mxrp/cut.sh`（和 `cont.sh`），rs `/data/n42-build/audit-notes/devnet/mxrp-rs.sh`，n42-26 `/data/n42-build/matrix-n42-26/mxrp-26.sh`。
- 它们写死了演练的路径、127.0.0.1 和演练端口，上线不用。上线用下表的启动脚本，门槛见第 4 节：

| 客户端 | 上线启动脚本 | sha256 |
|---|---|---|
| gov5 | `/data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh`（旁边的 `mkid.py` 生成网络密钥，sha256 c1c865b45ba3c5811d203ef8ed7356b62a0279ae7072ab4d35e36932fe242559） | 45154b60d2840fee97525a6f1321321bf2b421a73c94a66d3764ea9f4563daa6（N7 之后冻结，2026-12-10；旧值 513a808e…7e85 和 N7 之前的值都已作废） |
| rs | `/data/n42-build/release-chain94/rs-n7-launcher.sh` | 272124526c14a62d616b3c301a1c0f47c728e98e6647c288ee612640cb214a9b |
| n42-26 | `/data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh` | b503ec2caa1787eb3614304efb5c1651b9295829e45b34606f5d70ab38cc48ab |

- rs 和 n42-26 的启动脚本**已冻结**（2026-12-09，启动脚本演练之后又改过两次）。上面是冻结版本的 sha256，2026-12-09 用 `sha256sum` 重新核对过；n42-26 启动脚本在 N7 里没有改动（sha256 b503ec2c…48ab，2026-12-10 重新核对）。gov5 的启动脚本在 N7 之后已重新冻结（上表是新的 sha256）。旁边的 `n7-cutover-26.sh.bak-pre-L` 是旧版本，不用。以后任何修改都要协调者同意，并重跑三家的 “必须拒绝” 检查；sha256 变了要告知三家。

```
sha256sum /data/n42-build/release-chain94/rs-n7-launcher.sh \
  /data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh \
  /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh \
  /data/n42-build/release-chain94/manual-inputs-n7/mkid.py
```
- 三个启动脚本都不打印任何密钥内容。“一把密钥一个进程” 的检查比对的是密钥**内容**，不是路径：另一个进程用了这把密钥的副本也会被拒绝。但它们只看得到**同一台主机**上的进程，也看不到经 JSON 列表、标准输入或环境变量交给进程的密钥（gov5 预备阶段的密钥 2–6 就是经 JSON 列表交的）。即使在同一台主机上，三家的门槛也互相看不全（gov5 的门槛没看到 n42-26 正在运行的密钥副本）。所以第 0 节的四条规则必须由人遵守。
- **gov5 启动脚本**（节点 0–6 和跟随节点）。从演练的 `cut.sh` 改来，启动行与演练相同（另加 `--p2p.identify-private`）。
  - 测试状态：在启动脚本演练里从头到尾跑过（`init`、`start`、`export`、`stop`、`seal`、`maxviews`、`follower-init`、`follower-start`、`restart`、`refloor`），修了 G1–G10 十个问题。之后加了 `check`，在正式输入上跑过（第 6 节第 0c 项）。没跑过：plain（非 reflink）复制 53 GiB；127.0.0.1 以外的地址。
  - 环境变量：`ROOT`（放 `node<i>/` 数据目录的空目录，0700），`SRC`（未动过的 t-final-nowit，只复制不打开；回退时是 t-final），`GENESIS`（原地读；链号也从这里读），`KEYS`（7 把 BLS 私钥的 JSON 列表）或 `KEYDIR`（放 `member<i>.key` 的目录，带不带 `0x` 都行），`KEYVIEWS`（`KEY-VIEWS.md`），`PEERS`（其他运维的成员地址，每行一个多地址），`IDX`（这次操作的节点序号，例如 `IDX="0 1 2 3 4 5 6"`），`IP`（监听地址，默认 127.0.0.1，上线设成主机地址），`COPY`（`reflink`，默认；或 `plain`）。`BIN`、`DUMP` 默认是上表的两个文件。`FORCE_INIT=1` 只用于测试链或负责人决定之后（第 12 节）。
  - 子命令：
    - `check <i> <F>` / `check all <F>`：跑第一次启动之前的全部门槛，不 `init`、不启动、不写文件（设了 `CHECK_LOG` 才追加日志）。门槛：F 高于 `MAX_SIGNED_VIEW`；节点程序和导出工具的 sha256；genesis 链号和 7 个验证者；`SRC` 存在且没被占用；对端文件；每个节点的密钥格式和文件权限、密钥不在用（比对内容）、端口空闲、验证者地址。要已初始化数据目录才能查的门槛打印 `SKIPPED (needs init)`。没有门槛失败才退出 0。`init` 之前跑一次，`init` 之后再跑一次（那时跳过的门槛也会查）。
    - `init`：从 `SRC` 复制每个 `IDX` 的数据目录，写网络密钥和验证者密钥。目录已存在、密钥文件缺失、密钥在别的进程里，都拒绝。它在 `ROOT` 的上级目录里记一份 `.n7-roots`；以前的某个 `ROOT` 里已有提交的块，就拒绝新的 `init`（第 12 节）。
    - `start`：**一个数据目录的第一次启动。** 必须给 `FLOOR=<F>`，且 F > `KEY-VIEWS.md` 的 `MAX_SIGNED_VIEW`，否则拒绝。成功后写 `<目录>/FLOOR_SET`。目录已有 `FLOOR_SET` 就拒绝（要用 `restart`）。端口被占、密钥副本在别的进程里，也拒绝。
    - `restart`：**同一数据目录以后的启动。** 不收 FLOOR（给了就拒绝），节点自己的投票记录决定下限。目录没有 `FLOOR_SET`（从没带下限启动过）或已 `SEALED` 就拒绝。
    - `refloor`：中止之后，用一个**更高**的新 `FLOOR=<F>` 启动一个已存在、已停、没封存的数据目录。F 必须高于 `MAX_SIGNED_VIEW`、高于目录上已有的下限、高于这个目录自己日志里的每一个 VIEW。`DRY=1` 只做检查，什么都不启动。
    - `stop`：发 SIGTERM（每个最多等 300 秒），然后核对没有进程在用这个数据目录、端口都关了，否则报错退出。
    - `status`：每个节点的 pid、高度、对端数、是否封存。
    - `export`：从**运行中**的节点 0 导出状态包到 `<ROOT>/bundle`。
    - `seal`：交接时核对节点已停、端口已关、数据库没被打开，然后删掉密钥文件，写 `SEALED`。
    - `maxviews`：`OUT=<文件>`，每个 `IDX` 写一行 `<密钥序号> <maxviews 值>`（rs `N7_MAXV` 的格式）。**maxviews 值 = 这把密钥记录到的最高 VIEW + 1。** 改动后（正在改，第 8 节 G6）：最高 VIEW 取 “用 hotstuff-inspect 工具离线读出的投票记录” 和 “节点日志（包括轮转后的文件）” 中较大的那个；投票记录读不出来就 FAIL。
    - `follower-init`、`follower-start`：不带密钥的跟随节点（第 2 节）。
    - 一把密钥的**新**数据目录永远要用 `start`，带高于这把密钥最高签名 VIEW 的 FLOOR。
  - 端口：节点 0、1（gov5 自己的成员）TCP 30740+i、UDP 30840+i、HTTP 20180+i；**节点 2–6 只在预备阶段存在**，用 TCP 32180+i、UDP 32280+i、HTTP 20910+i（`PTCP0`、`PUDP0`、`PHTTP0`），不占成员端口，所以 rs 成员 2–4、n42-26 成员 5、6 在同一台主机上也能用 30742–30746。跟随节点 30749 / 30849 / 20189。HTTP 只绑 127.0.0.1。7 个 gov5 节点都在同一个 `IP` 上（脚本按 `$IP` 拼 gov5 之间的静态对端）。
- **rs 启动脚本**（成员 2、3、4）。程序原地读密钥文件。每次运行先在 `N7_BIN` 里做 `sha256sum -c SHA256SUMS`，不符就拒绝。
  - 环境变量：`N7_ROOT`（数据根目录，成员 i 在 `$N7_ROOT/m<i>`；**必须可写**，连 `check` 都会在里面建 `jwt.hex` 和 `records/launcher.log`），`N7_GENESIS`（genesis 文件），`N7_KEYDIR`（放 `member<i>.key` 的目录，密钥 0600。正式密钥在 `idx<i>/member<i>.key`，所以**每个成员单独给** `N7_KEYDIR=<密钥根目录>/idx<i>`；或者运维把三个密钥文件放进 rs 主机上的同一个目录），`N7_PEERS`（对端文件，每个成员一行 `/ip4/…/tcp/<port>/p2p/<id>`），`N7_MAXV`（每把密钥一行 `<序号> <最高签名 VIEW>`，取自 `KEY-VIEWS.md`；今天 2、3、4 都是 14743490；当前文件 /data/n42-build/mxpin2n7-rs/records/maxv-n7-final.txt，sha256 c8622d96193d35214a7e6b71f33f1834f2be29eb63b8bd05c872792c9d79cdfa，旧的 maxv.txt 已作废）。可选：`N7_BIN`（默认 `/data/n42-build/bin-rs-c603986`），`N7_IP`（共识监听地址，默认 127.0.0.1），`N7_CPUS`，`N7_GOV5_PREP_PORT_BASE`（gov5 预备节点的 TCP 端口基数，默认 32180，要与 gov5 的 `PTCP0` 一致）。`N7_TEST_FLOOR_MIN` 只用于测试链：设了它，脚本每次运行都打印 `WARNING: N7_TEST_FLOOR_MIN=<n> replaces the live floor minimum 14742944 (chain id <id>). TEST CHAIN ONLY, never in the cutover.`；genesis 的链号是 94 时拒绝（`REFUSE: N7_TEST_FLOOR_MIN is set and the genesis is chain 94 …`）。上线绝不设置。
  - 子命令：`check <i> <F|none>`（只做检查，什么都不启动），`init <i> <状态包目录>`，`start <i> <F|none>`，`stop <i>…`（核对过的停止），`votelog <i>`（停后读投票记录）。
  - 端口（成员 i）：libp2p TCP 30740+i，RPC 20180+i，WS 20580+i，authrpc 20380+i，执行层 p2p 20480+i。RPC、WS、authrpc 和执行层 p2p 都只绑 127.0.0.1。
- **n42-26 启动脚本**（成员 5、6）。没有内置任何密钥路径；所有主机相关的值都由运维在环境变量里给出：`M`（5 或 6），`DIR`（成员根目录，数据目录是 `$DIR/node`），`G`，`KEY`，`PEERS_FILE`（其他成员的多地址，逗号分隔），`BIN`/`BSHA`，`INIT`/`ISHA`，`IP`（共识监听地址），五个端口 `P_CONS P_EL P_HTTP P_AUTH P_HUB`，`MAX_SIGNED_VIEW`。只在第一次启动时给：`BUNDLE`、`FLOOR`。
  - `N7_TEST_FLOOR_MIN` 只用于测试链，上线绝不设置。设了它，脚本每次运行都打印 `WARNING: N7_TEST_FLOOR_MIN=<n> replaces the live minimum 14742944 - TEST CHAINS ONLY`。两道拒绝：先查路径（密钥或 genesis 在 `~/.n42-secrets/` 下就 `REFUSE: N7_TEST_FLOOR_MIN with a live key or genesis`），再查内容（genesis 的链号是 94 就 `REFUSE: N7_TEST_FLOOR_MIN on chain 94`）。局限：genesis 不是合法 JSON 时读不出链号，WARNING 行里写 `chainId unreadable`，不拒绝（节点本身也起不来）。**上线日志里出现 WARNING 行，运维立即停下。**
  - `KEY`：0600，属于运维本人，内容必须是 64 位**不带 `0x`** 的十六进制，否则在建任何数据目录之前就拒绝。交来的密钥带 `0x` 时，运维做一份 0600 的不带 `0x` 的副本，放在哪里由运维定；链号 94 的检查不看密钥路径，副本放在 `~/.n42-secrets/` 外也照样拒绝 `N7_TEST_FLOOR_MIN`。
  - 子命令（写在命令最后）：
    - 不写：第一次启动（导入加启动）或重启。
    - `dry`：做全部拒绝检查，不建数据目录，什么都不启动。**先查 FLOOR**（下限不对总是第一条拒绝）；还没有状态包时，`BUNDLE` 那道门槛打印 `BUNDLE gate SKIPPED (no bundle yet)`，所以准备阶段就能用。`dry` 要求 `p2p.hex` 已存在，所以先跑 `p2pid`。真正的启动仍然要 `BUNDLE`。`dry refloor` 检查一次 `refloor`。
    - `refloor`：中止之后，用更高的新 `FLOOR` 启动已存在的数据目录（第 12 节）。
    - `p2pid`：只需要 `M` 和 `DIR`。第一次运行时生成 `$DIR/keys/p2p.hex`（libp2p Ed25519 种子，32 个随机字节写成 64 位十六进制，0600），以后不覆盖；打印 `peer id m<M>: 12D3KooW…`，再运行打印同一个标识。需要带 Ed25519 的 openssl。上线前做（第 5 节）。
  - 脚本没有 `$DIR/keys/p2p.hex`（0600）就拒绝启动。这个文件在重启和中止之间一直保留：换一个就是新的对端标识，所有人的对端清单都要改。
  - 每次停止和重启都以 `stop verified (no process on <数据目录>, ports closed)` 结束。日志出现 `STOP NOT VERIFIED` 时脚本退出 1：先找到列出的进程或端口，这把密钥才能再启动。
  - 脚本在运行时不要原地覆盖它的文件；要改就改名替换。

## 4. 投票下限（必须遵守）

**规则（负责人决定：7 把密钥沿用）**
- 任何一把密钥，都不在它以前签过的最高 VIEW 或更低的 VIEW 上签投票、提交投票或提案。
- 低于下限的超时消息是允许的。安全靠投票和提案；任何罚没证据都不算超时消息。
- 当前 MAX_SIGNED_VIEW = **VIEW 14,743,490**（`KEY-VIEWS.md`，演练路径 2 结束后的最终值）。
- **F_live = VIEW 14,743,496**。再用任何一把 n7 密钥做测试，这个数就要抬高。窗口前必须重读一次（第 6 节第 2 项）。

**每家启动脚本的门槛**
- 下限是必填参数，没有默认值。缺下限、或下限不高于 MAX_SIGNED_VIEW，就拒绝启动。
- gov5：`start` 必须给 `FLOOR=<F>`。脚本从 `KEY-VIEWS.md` 读 `MAX_SIGNED_VIEW`；读不到、或 FLOOR ≤ MAX_SIGNED_VIEW，拒绝。它给每个节点传 `--consensus.vote-floor F`。数据目录已有 `FLOOR_SET`（已启动过）或 `SEALED` 时也拒绝。以后的启动用 `restart`，不带 FLOOR，靠投票记录；中止后要更高的下限用 `refloor`（第 3 节）。
- rs：`start <i> <F>`。脚本从 `N7_MAXV` 读这把密钥的最高签名 VIEW。要求 F > 这个值，且 F ≥ 14742944；已有投票记录时，F 还必须高于投票记录里签过的最高 VIEW。另外拒绝：密钥文件不存在或不是 0600；这个成员已在运行；`N7_MAXV` 里没有这把密钥的行；这个成员的任何端口被占；本机有进程的命令行里有这把密钥（同路径或同内容的副本）；本机上 gov5 这把密钥的预备端口（32180+i）开着。不带下限（`none`）只在已有投票记录时允许。
  - 注意：rs 脚本只查**本机**。gov5 在另一台主机上时，它查不到 gov5 的节点 2–6。只能靠第 0 节规则 1：gov5 的书面确认。
- n42-26：`FLOOR=<F>`，只在第一次启动（导入）时给。脚本算 MINFLOOR = max(14742944, MAX_SIGNED_VIEW + 1)，`MAX_SIGNED_VIEW` 必须在环境里给出。缺 FLOOR 或 F < MINFLOOR 就拒绝；本机已有运行中的节点用同一把密钥（比对内容）也拒绝。数据目录已存在时给 FLOOR 或 BUNDLE 拒绝（要用 `refloor`）；数据目录已导入但从没启动过（没有投票记录）时，不带 FLOOR 的启动也拒绝（要用 `refloor`）。
  - **n42-26 启动脚本不知道 F_live。** 它只算 MINFLOOR = MAX_SIGNED_VIEW + 1 = 14743491（常量 14742944 已不起作用），所以 FLOOR 14743491 到 14743495 也会通过脚本检查；运维**必须显式给 `FLOOR=14743496`**（交接时给 floor_k），不能靠脚本默认值或最低值。（n42-26 在 N7 后用冻结脚本实测，输出 /data/n42-build/mxpin2/launcher-check-final/out.txt，sha256 7fa13d9a3e3517bd03c80023958340f1c036f9849b5f74e478a1f17a25a2b350。）
- **两个脚本的最低值都是上线值 VIEW 14,742,944**（演练时是 14,742,576）：rs `FLOOR_MIN=14742944`，n42-26 `LIVE_MIN=14742944`。每把密钥的最低值 = max(14742944, 这把密钥的 MAX_SIGNED_VIEW + 1)。设置 `N7_TEST_FLOOR_MIN` 会换掉这个最低值，所以上线时绝不设置（第 0 节规则 3）。
- N7 之后上线值是 MAX_SIGNED_VIEW 14,743,490、F_live 14,743,496。上面两个脚本里的常量（rs `FLOOR_MIN`、n42-26 `LIVE_MIN`）和 WARNING 文字是冻结脚本里的 14742944，没有改。所以脚本实际拒绝的最低值是 max(14742944, MAX_SIGNED_VIEW + 1) = 14,743,491；F_live 14,743,496 是运维给的输入，不是脚本常量。
- **三家的下限含义不同**：
  - gov5 的下限也拦截低于它的超时消息；在记录到的最大值上重复发同一条超时是允许的。
  - rs 和 n42-26 的下限只拦截投票、提交投票和提议；它们的超时消息走另一条独立的水位线，同一个视图的超时可以重复。
  - 三家共同的重启规则：重启后的第一条投票、提交投票、提议，必须高于投票记录里同类的最后一条；超时可以等于已进入的视图。
  - rs 启动脚本的下限必须高于每个成员投票记录里的最大值。

**“必须拒绝”检查（每家，在真正启动之前做一次）**
- 用过低的下限（等于 MAX_SIGNED_VIEW，即 `FLOOR=14743490`）运行一次启动命令。**必须拒绝。** 不拒绝就停下，不往下做，上报协调者。
- 这个检查只能在**这把密钥不在任何进程里**的时候做。万一脚本没拒绝，也不会出现一把密钥两个进程。
- gov5：在第 8 节 G1（初始化）之后、G2（启动）之前做：

```
FLOOR=14743490 IDX="0 1 2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh start
# 预期输出：REFUSED: FLOOR 14743490 is not above MAX_SIGNED_VIEW 14743490（什么都不启动）
```

  这个检查在启动任何节点之前就拒绝，不需要节点在运行。启动脚本演练里试过这个拒绝。
  `init` 之前也可以用 `check`（不需要数据目录，什么都不写）：

```
<G1 的环境变量> /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh check all 14743490
# 预期：check FAIL  floor above MAX_SIGNED_VIEW: FLOOR 14743490 is not above MAX_SIGNED_VIEW 14743490
#       … check RESULT: REFUSED; nothing started，退出码 1
<G1 的环境变量> /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh check all 14743496
# 预期：没有 FAIL；init 之前 7 行 SKIPPED (needs init)；check RESULT: all gates passed or skipped; nothing started，退出码 0
```

- rs：`check` 子命令做全部拒绝检查，什么都不启动。**在还没有数据目录时就能做**（只有 `none` 需要投票记录）。在 G0 做（密钥已到位、还没有任何进程），每个成员一次：

```
N7_ROOT=<数据根目录> N7_GENESIS=<genesis> N7_KEYDIR=<member<i>.key 所在目录> N7_PEERS=<对端文件> N7_MAXV=<最高 VIEW 文件，现为 maxv-n7-final.txt，见第 4 节> \
  /data/n42-build/release-chain94/rs-n7-launcher.sh check <i> 14743490
# 预期：REFUSE m<i>: floor 14743490 not above MAX_SIGNED_VIEW 14743490 of key <i>，退出码 2
/data/n42-build/release-chain94/rs-n7-launcher.sh check <i> 14743496     # 同样的环境变量
# 预期：check m<i> PASS floor=14743496 max_signed=14743490
```

  rs 在 2026-12-09 试过：F = 14742944 通过；F = 14742938、F = 14742900、缺密钥、没有投票记录时给 `none`，都拒绝；启动脚本演练里又拒绝了 11 种情况，外加 3 次 “gov5 预备端口开着”。`start` 启动前先跑同样的检查。
  （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
  rs 已在新值上重跑（启动脚本未改，sha256 272124526c14a62d616b3c301a1c0f47c728e98e6647c288ee612640cb214a9b，`FLOOR_MIN` 仍是 14742944，`peers.txt` 未改；`N7_MAXV` 用 /data/n42-build/mxpin2n7-rs/records/maxv-n7-final.txt，sha256 c8622d96193d35214a7e6b71f33f1834f2be29eb63b8bd05c872792c9d79cdfa，内容 `2|3|4 14743490`，旧的 maxv.txt 已作废）：成员 2、3、4 都是 `check 14743496` PASS（`floor=14743496 max_signed=14743490`），`check 14743490` REFUSE（`floor 14743490 not above MAX_SIGNED_VIEW 14743490 of key <i>`，退出码 2），`N7_TEST_FLOOR_MIN=1` REFUSE（chain 94，退出码 2）。输出 /data/n42-build/mxpin2n7-rs/records/N7-launcher-rerun-final.txt，sha256 a00ff55839f17fb6de0fda1d740300dff312e9a238245ea7eb20a48dcc375c4e。
- n42-26：`dry` 做全部拒绝检查，不建 `$DIR/node`，只写 `$DIR/run.log`，什么都不启动。**在还没有数据目录、也还没有状态包时就能做**：FLOOR 第一个查；没有状态包时 `BUNDLE` 门槛打印 `SKIPPED`。前提是先跑过 `p2pid`（第 5 节），否则停在 `p2p key … missing`。准备阶段做一次（第 6 节第 0c 项），H1 状态包到了以后再带 `BUNDLE` 做一次。

```
M=<5|6> DIR=<成员根目录> G=<genesis> KEY=<成员密钥> PEERS_FILE=<对端文件> \
BIN=/data/n42-build/bin-pin-675a9448/n42-node-pin-675a9448 BSHA=ce22684642ed0dce4b30523611c0229403db1eee02dbad6613d830bb92d005d9 \
INIT=/data/n42-build/bin-pin-675a9448/n42-init-snapshot-pin-675a9448 ISHA=69edaed1c73ebc8a529d11486d49bfb57351e4a01ad5f9affb93bad5a196bd4d \
IP=<共识地址> P_CONS=<> P_EL=<> P_HTTP=<> P_AUTH=<> P_HUB=<> MAX_SIGNED_VIEW=<协调者公布的值> \
FLOOR=14743490 [BUNDLE=<状态包目录>] bash /data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh dry
# 预期：REFUSE: FLOOR '14743490' below the n7 minimum <MINFLOOR>（MAX_SIGNED_VIEW = 14743490 时 MINFLOOR = 14743491，脚本常量 14742944 已不起作用）
# 换成 FLOOR=<F>（必须显式给：准备阶段 14743496，H1 用 floor_k；脚本只知道最低值 MAX_SIGNED_VIEW + 1 = 14743491，不知道 F_live）再跑一次 dry，预期：
#   （没有 BUNDLE 时）BUNDLE gate SKIPPED (no bundle yet)
#   checks ok; minfloor <MINFLOOR>; first 1; …   然后两行 DRY: …，退出码 0
```

  n42-26 在 2026-12-09 用假文件试过（从没用 n7 密钥）：FLOOR 14742943 拒绝；14742944 通过；MAX_SIGNED_VIEW 14743000 配 FLOOR 14742944 拒绝（最低 14743001）；缺 FLOOR 拒绝；程序 sha 不符拒绝。
  （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
  n42-26 已在新值上重跑（冻结脚本 b503ec2c…48ab）：`p2pid` 通过；`dry` FLOOR=14743490 → REFUSE（`FLOOR '14743490' below the n7 minimum 14743491`）；`dry` FLOOR=14743496 → `checks ok; minfloor 14743491`；设 `N7_TEST_FLOOR_MIN` 且 genesis 链号为 94 → REFUSE（`N7_TEST_FLOOR_MIN on chain 94`）。输出 /data/n42-build/mxpin2/launcher-check-final/out.txt，sha256 7fa13d9a3e3517bd03c80023958340f1c036f9849b5f74e478a1f17a25a2b350。

## 5. 静态对端清单（第一次启动之前全部配好）

演练里出过一次 17 分钟的停顿：gov5 的节点 0、1 在节点 2–6 还不存在时就启动了，没把它们当静态对端。之后每 2 分钟把 2–6 当作非静态入站连接断掉一次，走下限卡在 VIEW 14,741,904。

规则：
- **先把 7 个都初始化，再启动 7 个。** 每个 gov5 进程都把另外 6 个 gov5 进程写成静态对端（`--p2p.peer`）。
- gov5 节点 0、1 的静态对端里，还要提前写上 rs 和 n42-26 成员（位置 2–6）的地址。交接后它们要靠这些地址连上 rs 和 n42-26。gov5 上线脚本把 `PEERS` 文件里的每一行加给它启动的每个 gov5 节点（不只 0、1），所以 `PEERS` 文件在 G2 之前就要有 rs 和 n42-26 的完整地址（含对端标识）。
- rs 每个成员的 `--peer` 是 `N7_PEERS` 文件里除自己以外的每一行（脚本把含 `/tcp/<30740+i>/` 的行当作自己的去掉），必须包含 gov5 节点 0 和 1。**规则：rs 成员 2–4 以外，没有任何成员用共识端口 30742–30744**（否则 rs 会把那一行当成自己的去掉）。rs 2026-12-09 确认这一条就够了。n42-26 的 `P_CONS` 按第 3 节用 30745、30746。
- n42-26 每个成员的 `N42_TRUSTED_PEERS` 取自 `PEERS_FILE`（**逗号分隔**的一行），必须包含 gov5 节点 0、1 和其他成员。rs 和 gov5 的对端文件是**每行一个**，格式不同，运维各做一份。
- gov5 发给别人的对端行只有节点 0、1 的（节点 2–6 只在预备阶段存在，交接后不再运行）。

**规则 2（启动脚本查不到，必须遵守）**：每个成员的对端标识一生成（gov5 `init`、rs 生成 `node.key`、n42-26 `p2pid`），运维就把这个成员的对端行发给其他运维。**所有成员的对端行都配进各自的对端文件之前，任何成员都不启动**（gov5 的 G2 也算）。

**不配 rs / n42-26 成员行就启动 gov5 节点 0、1 的后果**：非静态对端一旦评分变坏，就在不到 1 毫秒内被断开，而且评分不会衰减（连接守门 `internal/p2p/connection_gater.go:79-87`，握手 `handshake.go:83-86`；只有静态对端豁免，见 `peers/status.go:369`）。这些断开只在 Debug 级别记日志，所以看不到报错。恢复办法：带着成员行重启（用 `restart`）。新的 gov5 启动脚本（45154b60…）在 `PEERS` 里没有任何 `/ip4` 或 `/dns` 行时，拒绝 `start`、`restart`、`refloor`、`follower-start`；`NO_PEERS=1` 可以越过，只用于准备阶段。`DRY=1` 跑完全部门槛，什么都不启动。

对端行的格式：
- gov5：`/ip4/<IP>/tcp/<30740+i>/p2p/<标识>`，i = 0、1（`init` 在日志里打出 `gov5 peer lines: …`，只取节点 0、1 的两行）。
- rs：`/ip4/<N7_IP>/tcp/<30740+i>/p2p/<m<i>/peer-id 里的标识>`，i = 2、3、4。
- n42-26：`/ip4/<IP>/tcp/<P_CONS>/p2p/<p2pid 打出的标识>`（QUIC：`/ip4/<IP>/udp/<P_CONS>/quic-v1/p2p/<标识>`）。
- 启动后每个 gov5 节点检查对端数 ≥ 6（只读）：

```
IDX="0 1 2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh status
# 每个节点一行：node <i> pid=… height=… peers=<net_peerCount> sealed=…
grep -a -e 'Peer connected successfully' -e 'Peer disconnected' <目录>/log/n42.log | tail -1
# 字段 activePeers 是当前对端数
```

对端标识怎么来：
- gov5：`init` 用 `mkid.py` 为每个数据目录生成 `network-keys`（0600），标识写进 `$ROOT/peerids`，并在日志里打出 `gov5 peer lines: …`。跟随节点的 `network-keys` 在 `follower-init` 时生成。
- rs：上线脚本没有单独的 `nodekey` 子命令。`init` 在 `m<i>/node.key` 不存在时才生成它（0600），标识写进 `m<i>/peer-id`；rs 的规则是 `init` 之后把对端行发给其他运维。但 `init` 要状态包，在交接时才做，而 gov5 节点 0、1 在 G2 就要有 rs 的地址。所以 rs 在 G2 之前先单独生成。下面就是 `init` 里的那两行；`node.key` 已存在时，`init` 不再生成，沿用这个文件（rs 启动脚本第 78 行）：

```
mkdir -p $N7_ROOT/m<i>
(umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $N7_ROOT/m<i>/node.key)
/data/n42-build/bin-rs-c603986/h2_keygen --libp2p-peer-id-file $N7_ROOT/m<i>/node.key > $N7_ROOT/m<i>/peer-id
```

  然后发对端行（见上）。`m<i>/node.key` 在重启和中止之间一直保留。这一步只建 `m<i>/` 和这两个文件，**不要创建 `m<i>/el`**，否则之后的 `init` 会拒绝（rs 2026-12-09 确认：`init` 沿用已有的 `node.key`）。
- n42-26：上线前在成员的主机上定好 `DIR` 后就做，不需要 genesis、状态包或验证者密钥：

```
M=5 DIR=<成员根目录> bash /data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh p2pid
# 预期：peer id m5: 12D3KooW…（M=6 同样做一次）
```

上线用的对端清单：【运维填写：每个成员的地址、p2p 端口、对端标识，汇总成一份清单发给三家】。

## 6. 上线前检查（窗口前一天到开始前）

0. **跨主机冒烟测试（协调者加的前提，不做不得进窗口）**：
   - 原因：到目前为止所有测试都在一台机器上，所有端口都在本地地址上，跨主机运行从没测过。
   - 在真实主机之间、用真实的地址和端口做。只用**测试密钥和测试 genesis**：绝不用 7 把正式密钥，绝不用正式数据（t-final、状态包）。
   - 通过标准：7 个成员都连上；出块 10 分钟；重启一个成员一次，它恢复投票。
   - 记录：日期、主机、结果。测试数据测完删除。【运维填写：日期、执行人、结果】。
   - **gov5 的新 genesis 警告（只影响这个冒烟测试）**：在 3fc75ccb 上，从**全新 genesis** 起的链还在 VIEW 1 时，不要重启任何 gov5 成员。等第一个块提交（成员日志里出现大于 1 的 view）之后再重启。原因：这个版本只在持久化的 view 大于 1 时才恢复锁、已提交证书和超时计数；在 VIEW 1 提交投票过的成员在 VIEW 1 重启，回来时带着 genesis 锁，可能在 VIEW 2 为冲突的块投票。
     - 万一有成员在 VIEW 1 停了：不要单独重启它。停下全部成员，删掉数据目录，从 genesis 重新开始这条测试链。
     - **链 94 上线不受影响**：t-final 持久化的 view 是 14,741,721，以后每次重启都更高（n42-52 和 gov5 都查过 3fc75ccb 的代码；rs 和 n42-26 说它们的客户端没有这个问题）。修复在 gov5 main 的 914a313a，上线版本 3fc75ccb 不变。
0b. **启动脚本演练（协调者加的前提）：已通过。** 2026-12-09，mxam46 cell L，结果文件 `/data/n42-build/mxam46/LAUNCHER-DRYRUN.md`。
   - 测试链 G12（链号 4361，计时 8000 / 12000 / 60000），全新测试密钥，上线的三个版本。三个启动脚本走完了整个流程：必须拒绝检查（三家都按要求拒绝）；gov5 带下限启动 7 个（F = 160）；走到下限并出块；从运行中的节点导出状态包；停掉并封存 2–6；rs 和 n42-26 带每把密钥的下限导入并启动；三家一起出块；每家用启动脚本重启一次，每家都试过 “抬高下限”；S1 比对 8 个 RPC（7 个成员加 gov5 跟随节点），0 个不一致的 HEIGHT。
   - 结论：**修完 25 个问题之后**通过（rs R1–R6，n42-26 26-1 到 26-9，gov5 G1–G10）。修之前的脚本不能交给运维；最严重的三个：rs 的 `stop` 只停了外壳进程，验证者和执行层带着密钥还在跑（R4，已修，三家的 stop 都改成核对过的停止）；“密钥在用” 只比对路径（已改成比对内容）；gov5 导出写死了链号 94。
   - **没有覆盖**：
     - 链 94 大小的状态包：由 mxrp 演练覆盖（导入约 90 秒，rs 每个成员约 13 GB 内存）。
     - 分开的主机：只由第 0 项的跨主机冒烟测试覆盖。
     - 改过的启动脚本跑在**正式输入**上：由第 0c 项补。
0c. **三家各用正式输入跑一次不启动任何东西的检查，并记录输出。**
   - **构建机上已做过（2026-12-09，冻结版本的启动脚本，只读）**，结果在 `/data/n42-build/mxam46/live-input-checks/`：
     - rs（`rs.txt`）：成员 2、3、4 都是 `check <i> 14742944` → `check m<i> PASS floor=14742944 max_signed=14742938`；`check <i> 14742938` → `REFUSE m<i>: floor 14742938 not above MAX_SIGNED_VIEW 14742938 of key <i>`。每次约 10 秒（扫描本机全部进程）。
     - （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
     - rs 已在新值上重跑（启动脚本未改，sha256 272124526c14a62d616b3c301a1c0f47c728e98e6647c288ee612640cb214a9b，`FLOOR_MIN` 仍是 14742944，`peers.txt` 未改；`N7_MAXV` 用 /data/n42-build/mxpin2n7-rs/records/maxv-n7-final.txt，sha256 c8622d96193d35214a7e6b71f33f1834f2be29eb63b8bd05c872792c9d79cdfa，内容 `2|3|4 14743490`，旧的 maxv.txt 已作废）：成员 2、3、4 都是 `check 14743496` PASS（`floor=14743496 max_signed=14743490`），`check 14743490` REFUSE（`floor 14743490 not above MAX_SIGNED_VIEW 14743490 of key <i>`，退出码 2），`N7_TEST_FLOOR_MIN=1` REFUSE（chain 94，退出码 2）。输出 /data/n42-build/mxpin2n7-rs/records/N7-launcher-rerun-final.txt，sha256 a00ff55839f17fb6de0fda1d740300dff312e9a238245ea7eb20a48dcc375c4e。
     - gov5（`gov5-check-verb.txt`）：`check all 14742944` → 34 PASS、7 SKIPPED (needs init)、0 FAIL，退出码 0；`check all 14742938` → 在下限门槛拒绝（1 FAIL：`FLOOR 14742938 is not above MAX_SIGNED_VIEW 14742938`），`check RESULT: REFUSED; nothing started`，退出码 1。
     - （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
     - gov5 已在新值上重跑：`check all 14743496` rc 0（35 PASS、7 SKIPPED、0 FAIL），`check all 14743490` 拒绝；输出 /data/n42-build/mxpin2/N7-archive/nostart-check-45154b60.txt。
     - n42-26（`26.txt`）：成员 5、6 都是 `FLOOR=14742938` → 第一条就是下限拒绝 `REFUSE: FLOOR '14742938' below the n7 minimum 14742944`；`FLOOR=14742944`（没有状态包）→ `BUNDLE gate SKIPPED (no bundle yet)`，通过到 p2p 密钥为止的全部门槛；在临时目录里跑过 `p2pid` 之后，最后一行是 `checks ok; minfloor 14742944; first 1; …`，退出码 0。
     - （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
     - n42-26 已在新值上重跑（冻结脚本 b503ec2c…48ab）：`p2pid` 通过；`dry` FLOOR=14743490 → REFUSE（`FLOOR '14743490' below the n7 minimum 14743491`）；`dry` FLOOR=14743496 → `checks ok; minfloor 14743491`；设 `N7_TEST_FLOOR_MIN` 且 genesis 链号为 94 → REFUSE（`N7_TEST_FLOOR_MIN on chain 94`）。输出 /data/n42-build/mxpin2/launcher-check-final/out.txt，sha256 7fa13d9a3e3517bd03c80023958340f1c036f9849b5f74e478a1f17a25a2b350。
     - 最终冻结版本上重跑过（2026-12-09 10:21Z）：rs（sha256 272124…4a9b）和 n42-26（e9031129…）结果同上；另外都试了**设了 `N7_TEST_FLOOR_MIN` 时拒绝**：rs `REFUSE: N7_TEST_FLOOR_MIN is set and the genesis is chain 94 (read from the genesis content). Unset it.`；n42-26 `REFUSE: N7_TEST_FLOOR_MIN with a live key or genesis`（路径检查先拒绝）。gov5 的 `check` 结果是在旧的 513a808e 版本上得出的，`maxviews` 改完后要重跑。
     - 这些检查都没有初始化、启动或导入任何东西，t-final 前后不变。
   - **运维在正式主机上重做一遍**，命令见第 4 节，只在没有任何进程持有这把密钥时做：
     - rs：每个成员 `check <i> 14743496`（PASS）和 `check <i> 14743490`（REFUSE），再带 `N7_TEST_FLOOR_MIN=1` 跑一次（必须 REFUSE）。`N7_KEYDIR` 每个成员单独给，`N7_ROOT` 必须可写。
     - n42-26：先 `p2pid`，再不带 `BUNDLE` 跑 `dry`，`FLOOR=14743490`（拒绝）、`FLOOR=14743496`（`checks ok`）、带 `N7_TEST_FLOOR_MIN` 的（拒绝）各一次。
     - gov5：`check all 14743496`（0 FAIL）和 `check all 14743490`（REFUSED）；G1 `init` 之后再跑一次 `check all 14743496`，这次 SKIPPED 的门槛也要通过。
     - 结果：【运维填写：每台主机的输出】。
1. **程序**：第 3 节的 sha256（包括启动脚本）在每台主机上核对一致。
2. **下限**：读 `KEY-VIEWS.md` 的 `MAX_SIGNED_VIEW=` 一行。应为 14743490。如果更高，F_live 改为比它大的最小的 8 的倍数，并通知三家；rs 的 `N7_MAXV` 文件和 n42-26 的 `MAX_SIGNED_VIEW` 同时改。
3. **没有任何进程持有 n7 密钥**：每个运维在自己的主机上 `pgrep -af n42` 和 `pgrep -af h2_validator`，并给出书面确认。
4. **起点数据没被动过**：t-final-nowit 的 `chaindata/mdbx.dat` 大小 56908316672 字节，修改时间 2026-12-10 03:14:16.206912029 -0500，sha256 c29bd90ef4418bcbdf0b6aec306f1b21a3de37a16486c6e1f47541b81361f0d1。回退源 t-final 的 `chaindata/mdbx.dat` 大小 126701535232 字节，修改时间 2026-12-04 19:04:07（`record.txt` 演练前后都是这个值），上线期间保留不动。只读检查，`ls -l` 或 `stat`（sha256 只对 t-final-nowit 做），不要打开数据库。
5. **充值账户（funder）nonce**，见第 6.1 节。
6. **演练数据已删除**，见第 6.2 节。
7. **磁盘和内存**：
   - gov5：G 阶段 7 个进程各一份 t-final-nowit 副本（`mdbx.dat` 56,908,316,672 字节 = 53 GiB，加 `network.json`；回退到 t-final 时是 126,701,535,232 字节 = 118 GiB）。
     - `COPY=reflink`（默认，`cp --reflink=always`）：要 XFS 或 Btrfs 的 reflink，而且 `ROOT` 和 t-final-nowit（回退时 t-final）在同一个文件系统上。演练机（XFS）上 7 份不到 10 秒；额外空间只随新块增长。参考：演练的 mxrp 和 mx7 gov5 数据目录 `du` 合计约 2.9 TB，删除后实际释放 261 GB。
     - `COPY=plain`：7 × 53 GiB = 371 GiB 实际空间（回退到 t-final 时 7 × 118 GiB = 826 GiB），复制用时没测过。
     - 每个节点从启动到 RPC 可用约 2–4 分钟（加载索引）；演练里节点间隔 3 秒启动。
     - 导出的状态包约 6.2 GB（qmdb.bin 5.5 GB，state.jsonl 0.6 GB）。
     - 每个 gov5 进程的内存：演练里没测。
     - 【运维填写：gov5 主机的文件系统（是否支持 reflink）和空闲空间】。
   - rs：每个成员 16 GB 内存、40 GB 磁盘（演练 B2：导入峰值 12.8–13.1 GB 内存，导入后 el/ 约 14 GB）。三个成员在同一台主机上并行导入，要约 40 GB 内存；一个一个导入，每个约 90 秒。
   - n42-26：每个成员导入峰值 1.7 GB 内存，运行 1.2 GB（刚启动 1.0 GB）；磁盘导入后 3.4 GB，加负载运行 45 分钟后 3.7 GB。
8. **端口**全部空闲（TCP 和 UDP）。
   - gov5 默认端口：节点 0、1 TCP 30740+i、UDP 30840+i、HTTP 20180+i；预备节点 2–6 TCP 32180+i、UDP 32280+i、HTTP 20910+i；跟随节点 30749 / 30849 / 20189（第 3 节）。gov5 改了 `PTCP0` 时，rs 的 `N7_GOV5_PREP_PORT_BASE` 要设成同一个值。**`N7_GOV5_PREP_PORT_BASE` 只能等于 gov5 实际使用的 `PTCP0`**：把它指到别的端口段会让 rs “gov5 预备端口仍开着就拒绝”的检查失效。反过来，rs 的 `check` 在这些端口开着时报拒绝是正常的（它分不清谁在用），准备阶段的预检要在 gov5 预备节点启动之前做；交接时的检查通过，本身就说明这些端口已关闭。脚本的退出码：拒绝为 2，缺必填变量为 1，接受为 0（rs 2026-12-09 核对，不经管道直接取）。
   - rs 的端口是脚本固定的（第 3 节：30740+i、20180+i、20380+i、20480+i、20580+i），和 gov5 预备节点不冲突。同一台主机上 gov5 预备节点 i 还在跑（32180+i 开着）时，rs 的 `check` / `start` 拒绝。
   - n42-26 的五个端口由运维给（`P_CONS P_EL P_HTTP P_AUTH P_HUB`）。`P_HUB` 是手机验证端口（StarHub）：675a9448 总会绑定它（UDP/QUIC，绑在 `IP` 上），关不掉。给它一个固定的空闲端口，主机防火墙丢弃发往它的入站 UDP（第 8 节 H3）。
   - 【运维填写：每个成员的端口表】。
9. **主机时钟同步。**
10. **对端清单**已发到三家（第 5 节）。
11. 不设置任何超时相关的参数或环境变量。**不设置 `N7_TEST_FLOOR_MIN`**（第 0 节规则 3）：每个运维在启动脚本所在的 shell 里确认 `env | grep N7_TEST_FLOOR_MIN` 没有输出；启动脚本的输出和日志里不得有 `WARNING: N7_TEST_FLOOR_MIN` 行，有就停下。
12. n42-26 的验证者密钥是 64 位不带 `0x` 的十六进制（第 3 节）；第 0c 项的 `dry` 会查。

### 6.1 充值账户 nonce

- 演练路径 2 的负载用了充值账户 0x0d8c0363ed14e2ce23f793b49ae336c804a818ab 的 nonce 6,755,904 到 6,755,938（35 笔），在一条已丢弃的分叉上。
- 上线链也从 t-final 出发。**这 35 笔原始交易在上线链上同样有效**，谁拿到都可以重放。
- 检查：上线链启动后、对外开放前，在每个成员的 127.0.0.1 RPC 上读这个账户的 nonce：

```
curl -s -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionCount","params":["0x0d8c0363ed14e2ce23f793b49ae336c804a818ab","latest"]}' \
  http://127.0.0.1:<RPC 端口>
```

- 预期值：**6,755,904**（gov5 确认）。来源：演练状态包 `state.jsonl` 里这个账户的行（导出点 HEIGHT 14,741,725）。HEIGHT 14,741,721–14,741,725 都是空块，所以这就是未动过的 t-final 上的值；加负载之前 `eth_getTransactionCount` 也读到同一个值。没有为此启动任何验证者密钥。
- 上线前后各查一次：上线后第一次检查时应仍等于 6,755,904。
- 如果大于预期值：说明有交易用掉了这些 nonce。立即停止对外开放，上报协调者。
- 不在日志、消息里打印充值账户的密钥（`prelude-funder.key`）。

### 6.2 演练数据

- 演练数据只在构建机上，**绝不带离构建机**，绝不复制到生产主机。包括：gov5 `/data/blockchain/gov5-work/p1mixed/mxrp/cut-p2/`（7 个数据目录和状态包 B2），`/data/blockchain/gov5-work/p1mixed/mxrp/p1/`，`/data/n42-build/mxrp/rs/`，`/data/n42-build/mxrp/n42-26/`，负载用的原始交易文件。
- gov5 部分已删除：2026-12-09 04:07 EST，gov5 删除了 mxrp 和 mx7 的全部 gov5 数据目录（包括路径 1 的）和两个状态包，负责人在 gov5 的会话里确认过。日志 `/data/n42-build/cleanup-4node/delete-mxrp.log`。证据是 `KEY-VIEWS.md` 事故一节的哈希表；小日志在 `/data/n42-build/audit-notes/mxrp-archive`。
- 其余部分按协调者的规定删除。删除的范围、时间和执行人：【待负责人决定：gov5 的部分（包括路径 1）已按负责人确认删除，证据改为 `KEY-VIEWS.md` 事故一节的哈希表。rs 和 n42-26 的演练目录（`/data/n42-build/mxrp/rs/`、`/data/n42-build/mxrp/n42-26/`）和负载用的原始交易文件哪些保留、哪些删除，要负责人定。原始交易和状态包一律删除】。

## 7. 时间表

### 7.1 做法 A：预备阶段 【待负责人决定】

前提：负责人决定做法 A，即 gov5 的主机在窗口之前就持有全部 7 把密钥文件，并且链从导出到窗口一直停着。（做法 B 里 gov5 的主机也持有 7 把，但只在窗口内。）一把密钥一个进程的规则照旧。

| 阶段 | 做什么 | 时长 | 谁 |
|---|---|---|---|
| 预备 | 第 8 节 G1–G5：初始化 7 个，启动 7 个，走到下限，出约 3 个块，导出状态包，停掉 2–6 并封存（`seal` 同时删掉它们的密钥文件） | 约 3 小时 55 分钟，加每个节点启动到 RPC 可用的 2–4 分钟 | gov5 |
| 预备之后 | 第 8 节 G6：读密钥 2–6 的最高 VIEW，抬高 `MAX_SIGNED_VIEW`；状态包（约 6.2 GB）经约定的私有渠道发给 rs 和 n42-26，并公布 sha256 | `seal` 几秒；读日志、改 `KEY-VIEWS.md` 几分钟；状态包传输取决于渠道 【运维填写】 | gov5 |
| 等待 | 链停着，不出块。节点 0、1 可以继续运行（停着时只签 F 以上的超时消息），也可以停下 | 到窗口为止 | gov5 |
| 窗口 | 第 8 节 H1–H5：rs 和 n42-26 导入（每个约 90 秒）并启动 | 约 3 分钟到第一个块；10 分钟没有提交就按 H4 处理 | rs、n42-26，gov5 配合 |

- 风险：从预备到窗口，链一直停着，没有提交。用户看不到任何损失，因为在 7 个中的 5 个投票之前，链还没上线。
- 节点 0、1 如果在等待期间停下，窗口时用 `restart` 重启同一数据目录，不给新 FLOOR，投票记录带着下限（gov5 确认；演练中 m1 重启后日志 journalFloor 14,742,576、lastVotedView 14,742,698，22 秒后重新投票）：

```
IDX="0 1" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh restart
```

  （演练脚本 `cut.sh` 每次启动都要求 FLOOR > MAX_SIGNED_VIEW，那是错的；上线脚本已改成 `start` / `restart` 两个子命令。）建议：等待期间不停节点 0、1。
- 预备阶段结束时间与窗口间隔多久：【运维填写】。

### 7.2 做法 B：不做预备

| 阶段 | 做什么 | 时长 |
|---|---|---|
| 窗口开始 | 第 8 节 G1（初始化 7 个） | reflink：7 份不到 10 秒（演练机 XFS）；plain 复制 826 GiB，用时没测过 |
| | G2 启动 7 个，确认对端 | 每个节点启动到 RPC 可用约 2–4 分钟 |
| | G3 走到下限：从 VIEW 14,741,721 到 VIEW 14,743,496，1,775 个视图，约 231 张超时证书 | 约 3 小时 50 分钟（第 7 个启动后 4 小时 35 分钟仍没有下限以上的提交就中止，第 12 节） |
| | G4 出约 3 个块，导出状态包 | 约 2 分钟 |
| | G5–G6 停 2–6、`seal`（删密钥文件、封存）、发 “B2 READY” | 约 1 分钟 |
| | H1–H5 交接 | 约 3 分钟（演练 173 秒；上限 10 分钟，第 8 节 H4） |
| 合计 | | 约 4 小时，加初始化 |

- 前几张证书较快（12 / 24 / 48 秒），之后每张约 60 秒（最大超时）。
- 演练实测：7 个 gov5 进程对端正确后，每分钟走 8 个视图；从启动到下限上第一个提交约 112 分钟，其中 17 分钟是对端问题造成的停顿（已由第 5 节修复）。演练的下限是 VIEW 14,742,576，比上线的低 920 个视图。

**走下限的算法和 N7 实测**
- 证书张数 ≈ (F − 起点) / 8 ＋ 路上跨过的 200 的倍数的个数（每跨过一个多一步，该步只前进 +1）。VAT 规则：ViewAfterTimeout(x) = min(W, B)，W = (x/8+1)*8，B = ((x-1)/200+1)*200+1（整数除法）。所以在 200 的倍数处的超时证书只前进 +1。
- 新值的算术（逐步按 VAT 算出）：从 VIEW 14,741,721 到 F = 14,743,496（8 的倍数；14,743,490 到 14,743,496 之间没有 200 的倍数），共 1,775 个视图、231 张证书（其中 19 步不是 +8）。
- N7 实测（旧下限）：153 张 +8 加 6 步 epoch +1 = 159 次视图变更，从 VIEW 14,741,728 到 14,742,952；每张约 60 秒；从 refloor（18:02:15Z）到走到 F（20:42:39Z）用了 2 小时 40 分钟；第一个提交在 20:43:49Z。按每张约 60 秒，新下限的 231 张约 3 小时 50 分钟。
- **不够法定数量的一组停着，不会把下限抬高。** N7 里 7 个成员中的 4 个停在同一个视图 14,743,040 上超过 4 小时（2026-12-09 21:05Z 到 2026-12-10 01:41Z）：没有签出任何新视图，只是把同一条超时消息重复广播。这种停顿不是在走下限，用第 8 节 G3 的 10 分钟规则处理（先查对端，第 5 节）。

## 8. 步骤

术语：G = gov5 运维主机上的进程，R = rs 运维，T = n42-26 运维。“持有” = 一个运行中的进程的密钥库里有这把密钥。**任何时刻，一把密钥只在一个进程里。**

### G0. 开始前

1. 每个运维在自己的主机上确认没有进程持有任何 n7 密钥：

```
pgrep -af n42
pgrep -af h2_validator
```

   每个运维给出书面确认。
2. 读 `MAX_SIGNED_VIEW`，算 F（第 4 节）。上线预期 F = VIEW 14,743,496。
3. 第 6 节的检查全部通过，包括第 0 项跨主机冒烟测试。
4. 三家在正式主机上做第 6 节第 0c 项的不启动检查（rs `check`，n42-26 先 `p2pid` 再 `dry`，gov5 `check all`），并记录输出。
5. 对端行已按第 5 节规则 2 互相发送并配好；rs 的 `node.key` 和 n42-26 的 `p2p.hex` 已生成。
6. 每个运维确认 `N7_TEST_FLOOR_MIN` 没有设置（第 0 节规则 3）。

### G1. gov5 初始化 7 个数据目录（每个一把密钥）

- 每个都从**未动过的 t-final-nowit** 做新的写时复制副本（回退时从未动过的 t-final）。不得用演练留下的任何数据目录。
- 演练命令（演练脚本，路径和端口是演练的）：

```
IDX="0 1" cut.sh p2 init ; IDX="2 3 4 5 6" cut.sh p2 init
```

- 脚本做的事：复制 `chaindata/mdbx.dat`（`cp --reflink=always`）和 `network.json`；生成网络密钥 `network-keys` 并记下对端标识；在 umask 077 下把第 i 把密钥写进该目录的 `keystore/`（目录 0700）。数据目录已存在就拒绝。
- 上线命令（数据目录位置 `ROOT` 【运维填写】）：

```
ROOT=<数据根目录> SRC=/data/blockchain/gov5-work/replayp1/n7h/t-final-nowit GENESIS=<genesis> KEYS=<7 把密钥的 JSON> \
KEYVIEWS=/data/n42-build/mxrp/KEY-VIEWS.md PEERS=<rs 和 n42-26 成员的地址文件> IP=<主机地址> \
IDX="0 1 2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh init
# 每个节点：node <i> initialised from … (reflink copy)；最后打出 gov5 peer lines: …（发给 rs 和 n42-26）
```

  以后对这些节点的每次调用都用同样的环境变量。上线脚本把第 i 把密钥写成 `keystore/bls_<地址>.key`。密钥也可以用 `KEYDIR=<放 member<i>.key 的目录>` 代替 `KEYS`。
- `init` 之前先跑 `check all 14743496`，之后再跑一次（第 4 节；这次 `SKIPPED (needs init)` 的门槛也要通过）。
- `init` 在 `ROOT` 的上级目录里登记 `.n7-roots`。以前登记过的 `ROOT` 里有已提交的块时，`init` 拒绝（第 12 节）。上线用一个全新的 `ROOT`。
- 日志最后打出 `gov5 peer lines: …`：只把节点 0、1 的两行发给 rs 和 n42-26（第 5 节）。
- 持有：G 持有 0–6 的密钥文件（还没有进程运行）。
- 然后做第 4 节的 gov5 “必须拒绝”检查。

### G2. gov5 启动全部 7 个，带下限

```
FLOOR=14743496 IDX="0 1 2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh start
```

- 脚本拼出的启动行（每个节点 i；上线的地址和端口 【运维填写】）：

```
n42-3fc75ccb --chain private --profile n42 --data.dir <节点 i 目录> \
  --p2p.no-discovery --p2p.local-ip <IP> --p2p.host-ip <IP> \
  --p2p.tcp-port <TCP> --p2p.udp-port <UDP> --p2p.min-sync-peers 0 --p2p.identify-private \
  --http --http.addr 127.0.0.1 --http.port <HTTP> --http.api eth,web3,net \
  --engine.miner --engine.etherbase <genesis 里验证者 i 的地址> --consensus.vote-floor 14743496 \
  --p2p.peer <其他 6 个 gov5 节点> --p2p.peer <PEERS 文件里的每一行：rs、n42-26 成员>
```

  - 节点 0、1：TCP 30740+i、UDP 30840+i、HTTP 20180+i；预备节点 2–6：TCP 32180+i、UDP 32280+i、HTTP 20910+i。
  - 启动前脚本拒绝：端口被占；这把密钥的副本在本机别的进程里（比对内容）。
- 以后重启同一数据目录用 `restart`，同一行去掉 `--consensus.vote-floor`（第 13 节）。

- 启动前脚本清掉所有 `N42_*` 环境变量。不传 `--config`。
- gov5 验证者：**不开 `--ws`，`eth` 不绑定任何对外地址，HTTP 只绑 127.0.0.1。**
- 每个节点核对：

```
grep -a 'operator vote floor' <目录>/log/n42.log | tail -1     # effectiveFloor 必须等于 14743496
```

- 每个节点 `activePeers` ≥ 6（第 5 节）。不够就停下排查，不要等。
- 持有：G 持有 0–6。

### G3. 走到下限

- 超时证书推着视图前进：约每张证书 8 个视图（200 的倍数处 1 个），约 60 秒一张，从 VIEW 14,741,721 走到 VIEW 14,743,496，约 231 张。
- 低于 F 只签超时消息。不加负载。
- 记录：开始和结束的 VIEW、证书张数、用时。
- 看进度（gov5 日志里签过的最高 VIEW）：

```
grep -a -o '"view":[0-9]*' <目录>/log/n42.log | sort -t: -k2 -n | tail -1
```

- 正常：VIEW 约每 60 秒升 8（每张证书一次）。
- **10 分钟没有新证书**（VIEW 不动）：
  1. **不要重启任何进程。**
  2. 查每个成员：静态对端里写了全部另外 6 个，而且 6 个都连着（`activePeers` ≥ 6，第 5 节）。演练就因为这个丢了 17 分钟。
  3. 上报协调者，等协调者指示。
- **第 7 个成员启动后 4 小时 35 分钟，仍没有下限以上的提交**：停下，按第 12 节 “中止和重来” 做。
- 第一个签名（投票）的 VIEW 必须 ≥ 14,743,496。演练中下限是 14,742,576，第一个投票在 VIEW 14,742,584。

### G4. 出约 3 个块，从运行中的节点 0 导出状态包

- 等至少 3 个提交，提交的 VIEW 都 ≥ F。
- 节点 0 必须在运行（停下的节点导不出可用的包）：

```
/data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh export
# 先核对导出工具 sha256，再运行：
# n42-reth-state-dump-3fc75ccb -datadir <ROOT>/node0/chaindata -chain-id <genesis 里的链号，94> -bundle <ROOT>/bundle
# 最后把各文件的 sha256 打出来并写进 <ROOT>/bundle.sha256
```

- `<ROOT>/bundle` 已存在、节点 0 没在运行、导出工具 sha 不符，都拒绝。
- 导出工具取源节点的链头作为导出点 P，需要 HEIGHT P+1 的区块头和它的提交证书，所以只能从**运行中**的节点 0 导出（等待锚定证书默认 2 分钟），不能直接对 t-final 导出，也没有指定导出点的参数。
- 记录：导出点 P（HEIGHT，`bundle.json` 的 `pivot_number`）、锚定证书 q（VIEW，`bundle.json` 的 `anchor_qc_view`）、`bundle.sha256`。
- 演练：导出约 2 分钟；状态包 6.2 GB；P = HEIGHT 14,741,725，q = VIEW 14,742,589。

### G5. 交接停机：停掉 2–6 并封存

```
IDX="2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh stop
# 发 SIGTERM，每个最多等 300 秒；然后核对没有进程在用数据目录、端口都关了
# 预期最后一行：stopped: 2 3 4 5 6 (no process on the datadir, ports closed)；否则报 REFUSED 退出，不往下做
IDX="2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh seal
# 预期每个节点：node <i> SEALED: pid gone, ports closed, key file removed
```

`seal` 对节点 2–6 逐个核对，任何一项不过就拒绝：
1. 进程没了，也没有别的进程在用这个数据目录。
2. 端口关了：预备端口 TCP 32180+i、UDP 32280+i、HTTP 20910+i 都不在监听。
3. 没有进程打开它的 `chaindata/mdbx.dat`（`fuser`）。
4. 然后删掉 `keystore/` 里的密钥文件，写 `SEALED`。脚本拒绝启动（`start` 和 `restart`）有 `SEALED` 的节点。投票记录保留。**这些目录永远不再启动。**

- 持有：G 只持有 0、1（节点 2–6 的密钥文件已删）。
- **从这里开始链停着**（7 个中只有 2 个，凑不成超时证书也凑不成投票证书）。记下停顿开始的时间。
- 节点 0、1 继续运行。

### G6. 记录每把密钥签过的最高 VIEW，发 “B2 READY”

1. G 从节点日志和投票记录里读出密钥 2–6 各自在 G 进程里签过的**任何类型**的最高 VIEW（投票、提交投票、提案、超时）。写进 `KEY-VIEWS.md`，每把一行。抬高 `MAX_SIGNED_VIEW`。
   - 用 `maxviews` 写成 rs `N7_MAXV` 的格式，每行 `<密钥序号> <maxviews 值>`；文件已存在就拒绝。**gov5 `maxviews` 值 = 这把密钥记录到的最高 VIEW + 1。**
   - `maxviews` 正在改（gov5，未完成）。改完后它这样做，交接按这个行为写：
     - 最高 VIEW = max（用 hotstuff-inspect 工具离线读出的投票记录，节点日志，包括轮转后的文件）；
     - 投票记录读不出来就 FAIL，不写这把密钥的值。
     - 工具路径和 sha256：`/data/n42-build/release-chain94/gov5/hotstuff-inspect-ab5b2f17`，sha256 b7e350b428e8f66bed8173917a3fb156ff054887a72ba7759ca20fe7e6a0e1ae（分支 tool/hotstuff-inspect-maxview @ ab5b2f17，从上线版本 3fc75ccb 拉出，只改 cmd/hotstuff-inspect；只读打开数据库，节点进程还在时拒绝）；启动脚本 sha256 45154b60d2840fee97525a6f1321321bf2b421a73c94a66d3764ea9f4563daa6。`check` 会核对这个工具的 sha256；`refloor` 的“FLOOR 必须高于”检查也包含投票记录里的最大值。核对证据（测试链 4367，7 把测试密钥，经启动脚本）：两次停止后每把密钥的投票记录值与日志值相等（54、96），其中一个节点两次都是被 SIGKILL 停的。

```
OUT=<文件> IDX="2 3 4 5 6" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh maxviews
```

   - **交接的必须规则：只从日志得出的 maxviews 值不接受。`maxviews` 失败时，交接停止，密钥 2–6 在任何地方都不启动**（上报协调者）。
   - 这个文件就是 rs 的 `N7_MAXV`（密钥 2、3、4 的行）；`KEY-VIEWS.md` 的 `MAX_SIGNED_VIEW` 抬到文件里的最大值；n42-26 的 `MAX_SIGNED_VIEW` 取更新后的 `KEY-VIEWS.md` 的值。
   - 手工核对时的读法（只读）。签名行：`deferred vote: … voting`、`hotstuff: proposal broadcast`、`view timed out`，取其中最大的 `view`：

```
zgrep -ah -e '"msg":"view timed out' -e '"msg":"hotstuff: proposal broadcast"' -e '"msg":"deferred vote:' <目录>/log/n42.log* \
  | grep -o '"view":[0-9]*' | cut -d: -f2 | sort -n | tail -1
```

   - 投票记录在日志里的那一行（hotstuff-inspect 工具之外的另一种读法；节点每次启动时把它打进日志）：

```
grep -a 'recovering persisted state' <目录>/log/n42.log | tail -1
# 字段：lastVotedView, lastCommitVotedView, highestTimeoutView, sealReservedView, lockedQCView, committedQCView, view
grep -a 'operator vote floor' <目录>/log/n42.log | tail -1
# 字段：operatorFloor, journalFloor, effectiveFloor
```

     这把密钥的最高签名 VIEW 取日志签名行的最大值和这一行里 lastVotedView、lastCommitVotedView、highestTimeoutView 的最大值，取大的。
   - P 和 q 读 `bundle.json` 的 `pivot_number`（HEIGHT）和 `anchor_qc_view`（VIEW）。
   - 演练值：密钥 2–6 都是 VIEW 14,742,605。
2. G 给 R 和 T 发**书面**的 “B2 READY”。它就是第 0 节规则 1 要的确认，内容：
   - “密钥 2–6 已停并已封存”（G5 的 `stop` 和 `seal` 输出）；
   - 每把密钥（2–6）的 MAX_SIGNED_VIEW（`maxviews` 的文件）；
   - 状态包路径、P（HEIGHT）、q（VIEW）、`bundle.json` 的 sha256 和 `bundle.sha256`。
3. 状态包经约定的私有渠道交给 R 和 T：【运维填写：渠道】。
4. 两种做法都一样：节点 2–6 的密钥文件已在 G5 的 `seal` 里删掉，目录保持封存。从这里起 G 只在节点 0、1 的进程里持有密钥 0、1。做法 A 的预备阶段到这里结束。

### H1. 交接前核对（R、T）

- **规则 1（必须遵守）：没收到 gov5 书面的 “B2 READY”（“密钥 2–6 已停并已封存”，带每把密钥的 MAX_SIGNED_VIEW）之前，R 和 T 什么都不启动，也不导入**（n42-26 的导入和启动是同一条命令；rs 的 `init` 也不提前做）。只读的检查（rs `check`，n42-26 `dry`）可以做。rs 的 “gov5 预备端口” 门槛和三家的 “密钥在用” 门槛只看得到同一台主机，不能代替这份确认。
- **必须遵守：只从日志得出的 maxviews 值不接受。gov5 的 `maxviews` 失败时，交接停止，密钥 2–6 在任何地方都不启动。**
- 按 G6 抬高后的值更新：rs 的 `N7_MAXV` 文件（密钥 2、3、4 各一行），n42-26 的 `MAX_SIGNED_VIEW`。
- 算每把密钥的下限：

```
交接 FLOOR（密钥 k）≥ max(14743496, VAT(q+1), maxviews 值_k + 1)
# maxviews 值_k = 这把密钥记录到的最高 VIEW + 1（G6 的文件）
```

  - 启动脚本演练：maxviews 值 174 → 最低 175，实际用 176。
  - rs 脚本要求 floor 严格大于 `N7_MAXV` 里的值，n42-26 要求 FLOOR ≥ MAX_SIGNED_VIEW + 1，所以两家都接受的最小值就是 “maxviews 值 + 1”。
  - 交接 FLOOR 还必须 > `KEY-VIEWS.md` 里抬高后的 MAX_SIGNED_VIEW。
- 核对状态包：`bundle.json` 的 sha256 与 “B2 READY” 里公布的一致。
- rs：`check <i> <floor_i>` 必须 PASS（`N7_MAXV` 已换成 G6 的文件）；同一台主机上 gov5 的预备端口 32180+i 还开着时它会拒绝，这时不往下做。
- n42-26：状态包到了以后、导入之前，带 `BUNDLE` 再做一次第 4 节的 `dry`（FLOOR=14743490 必须拒绝；FLOOR=floor_k 必须 `checks ok`）。
- 演练实测：运维核对约 48 秒。

### H2. rs 导入并启动（成员 2、3、4）

导入（每个成员一次；成员的 `el/` 必须不存在）：

```
N7_ROOT=… N7_GENESIS=… N7_KEYDIR=… N7_PEERS=… N7_MAXV=… /data/n42-build/release-chain94/rs-n7-launcher.sh init <i> <状态包目录>
# 实际运行：n42-init-snapshot init --datadir m<i>/el --chain <genesis> --bundle <状态包> --consensus-datadir m<i>/consensus
# node.key 不存在时先生成（第 5 节已提前生成的会沿用）
```

预期（然后退出码 0）：

```
genesis: chain 94 genesis 0x359df452… (computed from the genesis file), 7 validators
bundle: n42-cp1-bundle/1 manifest verified, every listed sha256 matches
written: … accounts, … slots
state: 6755988 accounts, 24587 slots, every one a leaf of the snapshot      （演练数字）
anchor: block <P+1> <hash> -> …/el/qmdb/snapshot-anchor.rlp
consensus anchor: …/consensus/cp1-anchor-qc.bin
QMDB forest restored at block <P>; the node can start
```

- 用时：演练 B2 每个成员 89–91 秒（三个在同一台主机上并行导入）。内存峰值 12.8–13.1 GB，导入后 el/ 约 14 GB（第 6 节第 7 项）。
- 脚本把用时和内存峰值写进 `$N7_ROOT/records/launcher.log`。

任何拒绝（清单或 sha 不符、genesis 不符、目录已存在）都让这个成员停止交接，上报。

启动（只有第一次带下限）：

```
N7_ROOT=… N7_GENESIS=… N7_KEYDIR=… N7_PEERS=… N7_MAXV=… N7_IP=<共识地址> \
  /data/n42-build/release-chain94/rs-n7-launcher.sh start <i> <floor_i>
# floor_i ≥ 14743496，且 > N7_MAXV 里密钥 i 的值；以后重启用 start <i> none
```

脚本先做 `check`，再起执行层，执行层的 authrpc 端口监听后再起验证者。实际启动行（端口是脚本固定的，成员 i）：

```
n42 node --datadir m<i>/el --chain <G> --authrpc.addr 127.0.0.1 --authrpc.port 20380+i --authrpc.jwtsecret <root>/jwt.hex \
  --http --http.addr 127.0.0.1 --http.port 20180+i --http.api eth,net,web3,txpool --ws --ws.addr 127.0.0.1 --ws.port 20580+i --ws.api eth,net,web3 \
  --addr 127.0.0.1 --port 20480+i --disable-discovery --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip \
  --ipcdisable --txpool.pending-max-count 50000 --txpool.queued-max-count 50000 --txpool.max-account-slots 64
RUST_LOG=info,n42=debug h2_validator --datadir m<i>/consensus --chain <G> --index <i> --bls-key-file <N7_KEYDIR>/member<i>.key \
  --node-key m<i>/node.key --el http://127.0.0.1:20380+i --el-rpc http://127.0.0.1:20180+i --jwt <root>/jwt.hex \
  --listen /ip4/<N7_IP>/tcp/30740+i --propose --peer <N7_PEERS 里除自己外的每一行> --consensus.vote-floor <floor_i>
```

- 交易池参数（rs 确认上线带）：`--txpool.pending-max-count 50000 --txpool.queued-max-count 50000 --txpool.max-account-slots 64`，与演练相同。执行层没有 devp2p 对端；交易经验证者的 `--el-rpc`，走 gov5 的 `transaction_v2` gossip 主题传播。
- 启动后脚本把 `vote floor   :`、`cp1 anchor   :`、`execution    :`、`settlement   :` 几行抄进 `records/launcher.log`（第 9 节）。
- `--timeout-ms` 会被拒绝启动。不加任何超时参数。

### H3. n42-26 导入并启动（成员 5、6）

导入加启动（每个成员一次；数据目录必须不存在）：

```
M=<5|6> DIR=<成员根目录> G=<genesis> KEY=<成员密钥> PEERS_FILE=<对端文件> \
BIN=/data/n42-build/bin-pin-675a9448/n42-node-pin-675a9448 BSHA=ce22684642ed0dce4b30523611c0229403db1eee02dbad6613d830bb92d005d9 \
INIT=/data/n42-build/bin-pin-675a9448/n42-init-snapshot-pin-675a9448 ISHA=69edaed1c73ebc8a529d11486d49bfb57351e4a01ad5f9affb93bad5a196bd4d \
IP=<共识地址> P_CONS=<> P_EL=<> P_HTTP=<> P_AUTH=<> P_HUB=<> MAX_SIGNED_VIEW=<协调者公布的值> \
BUNDLE=<状态包目录> FLOOR=<floor_k> bash /data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh
# FLOOR 必须显式给（交接时 floor_k，见 H1）：脚本只算 MINFLOOR = MAX_SIGNED_VIEW + 1，不知道 F_live
```

- 脚本在 umask 077 下运行 `n42-init-snapshot --chain G --datadir $DIR/node/reth --bundle BUNDLE --n42-data-dir $DIR/node/consensus`。
- 预期：`CP1 init done: block <P> <hash> root <root>, q = <q>`（脚本抄进 `$DIR/run.log`，同时记下用时和内存峰值）。
- 用时：演练路径 2 每个成员 90–91 秒。内存峰值 1.7 GB；导入后磁盘 3.4 GB。
- 拒绝（状态包 sha 或清单不符、genesis 不符、数据目录已存在）就停止。

脚本拼出的启动行（地址和端口上线 【运维填写】）：

```
env -i N42_VALIDATOR_KEY=@KEY N42_P2P_KEY=@DIR/keys/p2p.hex N42_TRUSTED_PEERS=<peers> N42_DATA_DIR=DIR/node/consensus
  N42_CONSENSUS_PORT=P_CONS N42_STARHUB_PORT=P_HUB N42_LISTEN_IP=IP N42_ENABLE_MDNS=0 N42_ENABLE_DHT=0
  N42_H2_IDENTIFY_PRIVATE=1 N42_NO_AUTO_CONNECT=1 N42_CONSENSUS_VOTE_FLOOR=FLOOR（只在第一次启动）
n42-node node --chain G --datadir DIR/node/reth --disable-discovery --addr IP --port P_EL
  --max-inbound-peers 0 --max-outbound-peers 0 --http --http.addr 127.0.0.1 --http.port P_HTTP
  --authrpc.addr 127.0.0.1 --authrpc.port P_AUTH --ipcdisable --engine.persistence-threshold 0
```

- 脚本启动后留在前台监视节点：`touch $DIR/restart` 重启，`touch $DIR/stop` 停止（第 13 节）。

- 固定不变：`N42_ENABLE_MDNS=0`、`N42_ENABLE_DHT=0`、`N42_H2_IDENTIFY_PRIVATE=1`、`N42_NO_AUTO_CONNECT=1`、`--disable-discovery`、`--max-inbound-peers 0 --max-outbound-peers 0`、`--engine.persistence-threshold 0`、`--ipcdisable`。
- 设置 `N42_BASE_TIMEOUT_MS`、`N42_MAX_TIMEOUT_MS` 等影响共识的环境变量会被拒绝启动。`--rpc.forwarder`、显式的 `--rpc.pending-block full` 也会被拒绝。
- n42-26 没有 IPC。不加 `--ws`。HTTP 只绑 127.0.0.1。
- `N42_STARHUB_PORT`（手机验证端口，StarHub）：675a9448 总会启动 StarHub，没有任何环境变量能关掉它，**端口没法不绑定**（在 675a9448 上已核实：代码 `bin/n42-node/src/main.rs:4338` 无条件启动，N7 日志也有这行；来源 /data/n42-build/mxpin2/launcher-check-final/manual-claims-675a9448.txt，sha256 ec50948a687863d50c6c1b26166cd39c0c8570296fcc9740e1cbf266b3a8eab7）。它在 `N42_LISTEN_IP:N42_STARHUB_PORT` 上绑 QUIC/UDP（默认 9443）。做法：脚本必须给 `P_HUB`，设成一个固定的空闲端口；主机防火墙丢弃发往这个端口的入站 UDP。日志里会有 `Starting mobile verification StarHub (sharded) base_port=… ports=[…]`，这是预期的。手机验证在 Profile 1 上不可用。

### H4. 等第一个新块

- 持有：G 0–1，R 2–4，T 5–6。
- 演练实测：从 “B2 READY” 到第一个提交 173 秒（运维核对约 48 秒，导入约 90 秒，启动到投票约 35 秒）。
- 启动脚本演练（测试链，状态包很小，导入不到 1 秒）：rs 和 n42-26 启动后约 35 秒出第一个提交，三家都签了名。导入时间按 mxrp 的约 90 秒算。
- 7 个中有 5 个投票，链就恢复出块。预期停顿约 3 分钟。
- **交出状态包（发 “B2 READY”）后 10 分钟仍没有提交：**
  1. **不要重新启动任何已停的 gov5 进程**（2–6 的目录已封存，密钥已交出）。
  2. 查每个成员的下限（第 9 节的下限日志行）和对端（第 5 节）。
  3. 上报协调者，等协调者指示。

### H5. 记录

- 从 “B2 READY” 到每个成员第一次投票的时间；从 5 个成员上线到第一个提交的时间（停顿结束）。
- 然后做第 10 节的验收。

## 9. 启动时会看到什么

**gov5（`log/n42.log`）**
- `operator vote floor`，effectiveFloor = F。
- 签过的最高 VIEW 第一次投票必须 ≥ F（第 8 节 G3 的命令）。
- 其他以前测过的启动日志（旧草案，同一程序）：`HotStuff Profile-1 view timer`；`Node started external p2p server`；之后 `hotstuff: block committed`，轮到自己时 `hotstuff: proposal broadcast`。
- 不得出现：`range serving: committed head marker is not trustworthy`、`canonical head ran ahead of the executed chain`。
- 预期会出现、不算失败的 ERROR（只此一种）：`Failed to reconnect to peer`（连接被拒绝，或握手时 EOF / reset），目标是一个**还没开始监听**的成员端口，发生在分批启动期间，或某个成员被有意停止、重启的窗口内。按节点计数并记进记录（时间段、目标端口）。7 个成员都已监听超过 60 秒之后再出现这一行，或者出现任何其他 ERROR 文字：停下，按第 12 节处理。（2026-12-09 的 7 节点演练里，启动后约 4 分钟内节点 0–3 各有 4–14 行。）
- **交接之后这一行会一直出现，也是预期的**：成员 2–6 的准备阶段进程封存后，m0、m1 的静态对端清单里仍有它们的准备端口，于是 m0、m1 每隔几秒报一次 `Failed to reconnect to peer`，目标只是那几个已封存的准备端口，直到 m0、m1 下次不带这些对端重启为止（2026-12-09 实测：封存后两分钟内 m0 60 行、m1 55 行）。只对已封存的准备端口豁免，按节点计数并记下首末时间；目标是任何其他地址（尤其是 rs、n42-26 成员的正式端口在监听超过 60 秒之后）的同一行不豁免，按第 12 节处理。
- 走下限期间会看到：`not producing a block … reason vote_floor`；约每 60 秒一条超时、VIEW 升 8；没有区块。节点在走到下限之前会对下限以下的 VIEW 签超时消息（只签超时，不签投票、第二轮投票和提议），这是允许的，这些 VIEW 记进 `KEY-VIEWS.md` 的“仅超时”一栏。

**rs（`m<i>/v.log`，这几行也抄到 `records/launcher.log`）**，按顺序：
- `vote floor   : <F> (no vote at or below it)`：F 必须大于这把密钥在 `KEY-VIEWS.md` 里的最高 VIEW。
- `cp1 anchor   : locked on the anchor CommitQC of view <q>; entered view <q+1> (journalled)`
- `execution    : http://127.0.0.1:<20380+i>/`
- `settlement   : bundle start, safe = finalized = the pivot <P> …`，然后 `settlement   : split (latest = committed, safe = certified, finalized = certified and persisted)`
- 带投票记录重启时，`cp1 anchor` 那行是 `cp1 anchor   : present, not used (the consensus journal decides the start)`，下限沿用。
- （只适用于 4f9115079 之后的 rs 版本，除 `NOT READ` 外，4f9115079 本身没有这几行）带投票记录重启时，这一行后面还带 `; lock view <L>, not below the anchor CommitQC of view <q>`；如果还没有更高的锁落盘，改为 `cp1 anchor   : lock raised at this restart to the anchor CommitQC of view <q>; lock view <L>`，也是正常的。`cp1 anchor   : NOT VERIFIED (…)` 或 `cp1 anchor   : NOT READ (…)` 表示锚点文件损坏或读不出：保留文件并上报；随后若有 `entry lock   : raised at this restart to the journalled entry's CommitQC of view <n>`，说明锁已由投票记录补上。启动脚本不把 `entry lock   :` 抄进 `records/launcher.log`，到 `m<i>/v.log` 里看。
- `HotStuff Profile-1 view timer`，基础 / 最大有效值 12000 / 60000。
- 然后稳定：`sending vote to leader` / `received Decide, committing block`；越过 F 的第一个视图之后没有 `view timed out`。
- 运行中核对没有在 F 或更低的 VIEW 上签名：

```
sed -E 's/\x1b\[[0-9;]*m//g' m<i>/v.log | /usr/bin/grep -aE 'sending vote|commit vote|view timed out' | /usr/bin/grep -oE 'view=[0-9]+' | sort -t= -k2 -n | head -1
# 必须大于 F
```

**n42-26**，按顺序：
- `QMDB execution base: the CP1 pivot pivot=<P> pivot_hash=<hash> root=<root>`
- `AM43: effective vote floor F vote_floor=F operator_floor=Some(F) cp1_q=Some(q) journal=Missing`：vote_floor 必须等于 F。
- `Starting mobile verification StarHub (sharded) base_port=… ports=[…]`（预期，端口由防火墙挡住，第 8 节 H3）
- `Consensus P2P listening …`
- `Block added to canonical chain number=<P+1>`（从对端追块）
- `N42_COMMIT_STATE: Committed view=<v>`
- 没有 `ERROR`。绝不能出现：`REFUSE`（脚本）、`vote below floor`、`equivocation`。
- 刚启动时 `eth_blockNumber` 可能返回 -32002 `committed head not yet known, retry`，随后是已提交链头。
- 时间（演练路径 2）：进程启动到第一次投票、第一个提交约 35 秒。
- 注：旧的 “最长 174 秒（AM46 下 104 秒）” 是旧链的数字，n42-26 已从 CUTOVER-STEPS.md 里删掉，本链不适用。本链按第 8 节 H4 的实测和时限。

**所有客户端**：`HotStuff Profile-1 view timer` 显示基础 12000、最大 60000。不是这两个值就停下。

## 10. 验收（7 个都运行之后）

全部通过之前，链不对外开放。

1. **逐块一致**：从导出点 P 到链头的每个 HEIGHT，每个成员的区块哈希、stateRoot、receiptsRoot 都相同。每个成员在 127.0.0.1 上查：

```
curl -s -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["<HEIGHT 的十六进制>",false]}' \
  http://127.0.0.1:<RPC 端口>
# 比对 hash、stateRoot、receiptsRoot
```

   从状态包启动的成员没有 P 及以下的块；gov5 节点 0、1 有，单独记录。

   比对脚本（rs 提供，演练的 S1 比对）：

```
python3 -I /data/n42-build/audit-notes/devnet/mxrp-s1.py <lo HEIGHT> <hi HEIGHT> <out.tsv> <端口> <端口> …
# lo = P+1（P 是状态包导出点）；每个 HEIGHT 比对 (区块哈希, stateRoot, receiptsRoot)
# 每个 HEIGHT 写一行 TSV；打印不一致的 HEIGHT，以及所有端口都有的最后一个 HEIGHT
# 通过：不一致的 HEIGHT 为 0 个
```

   - 脚本只读 `127.0.0.1:<端口>`。7 个成员分在不同主机上时，要让运行脚本的那台主机在本地端口上读到每个成员的 RPC，且不对外开放：【运维填写：做法，例如 SSH 本地端口转发】。
2. **7 个都出块**：前几个任期里，7 个验证者每个都至少提议过一个被提交的块（任期轮换覆盖 7 个）。
3. **稳定状态 0 次超时**：每 8 秒一个块，每个出块者一个任期出 8 个块。区块时间戳间隔 16 秒表示丢了一个出块时刻。
4. **没有双签**：每个成员的投票记录和日志里，没有一把密钥在同一 VIEW 签两个不同的块。
5. **没有在下限或以下签名**：第 9 节的核对。
6. **充值账户 nonce** 等于预期（第 6.1 节）。
7. **重启**：演练中三家各重启一个成员一次，恢复投票的时间（协调者核定）：
   - gov5 m1：22 秒；
   - rs m3：26 秒，从停止算到第一次投票（停止到第一个 Decide 18 秒）；
   - n42-26 m5：7 秒，从进程启动算（启动到第一个提交 5 秒，到第一次投票 6.8 秒）。n42-26 脚本的 `restart` 在停和启之间另等 10 秒，所以从停止算约 17 秒。

   启动脚本演练（测试链）里又各重启一次：rs m3 启动命令后 33 秒第一次投票；n42-26 m5 3.3 秒；gov5 节点 1 停止后 9 秒。

   **上线后不为验证重启行为而重启任何成员**（协调者决定）：重启行为已在演练中验证（22 / 26 / 7 秒）。正式链上只在需要时才重启。需要重启时一次只动一个，等它恢复投票再动下一个（第 13 节）。
8. 通过后，协调者宣布 “7 个成员全部运行，验收通过”。这之后才能对外开放（第 11 节）。
9. 每个运维把每把密钥的最高 VIEW（投票和超时）报进 `KEY-VIEWS.md`，抬高 `MAX_SIGNED_VIEW`。

## 11. 对外开放前后的规则，查询接口的限制

**开放前**
- 7 个成员全部运行、第 10 节通过之前，不开放任何对外接口，不接受外部交易。

**谁对外**
- **n42-26 节点不提供任何对外 RPC。** 已知缺陷（675a9448）：从状态包启动后，`eth_getCode`、`eth_getStorageAt`、`eth_call` 按明确的区块号读取时返回错误的值（空 / 0），而且不报错。按区块号的 `eth_getBalance`，以及所有用 `latest` 的读取，是对的。
  - n42-26 的 HTTP RPC 只绑 127.0.0.1（`--http.addr 127.0.0.1`），不开 WS 和 IPC，任何 RPC 端口都不对外、不经代理转发。
  - 修复（n42-26 PR #151）**不在上线版本里**。它随上线后第一次升级到来，节点启动时修复已有的数据目录（第 13.1 节）。
- **gov5 验证者**：不开 `--ws`，`eth` 不绑定任何对外地址，HTTP 只绑 127.0.0.1。程序不检查这一条，靠运维遵守。
- **n42-26 没有 IPC。** 运维工具一律用 127.0.0.1 上的 HTTP。
- **验收通过后，对外 RPC 由 gov5 跟随节点和 rs 节点提供**（协调者决定）。n42-26 绝不对外（见上）。gov5 验证者不对外提供 eth 接口。
  - rs 启动脚本把 HTTP 和 WS 都绑在 127.0.0.1 上。对外怎么暴露（代理、地址、端口）：【运维填写】。rs 的 `latest` 可能多一个有证书但未提交的块（见下）。
  - gov5 跟随节点的对外接口：见第 2 节 gov5 的跟随节点步骤；地址 【运维填写】。

**`eth_getProof` 三家不同**
- rs：拒绝，-32004（不提供）。
- n42-26：超出它的证明窗口就拒绝（4444）。
- gov5：超出它的近期窗口返回 “state proof unavailable”，在链头返回的 storageHash 是 0。
- 不要对外承诺 `eth_getProof`，也不要用它做三家之间的比对。

**其他限制（旧草案，与节点数无关，同一版本）**
- `latest`：gov5 是已提交链头；n42-26 是已提交链头，启动时返回 -32002 请重试；rs 在日志接口以外可能多一个有证书但未提交的块。需要统一口径时用 `safe`。
- 带过滤条件的日志查询（`address`、`topics`）是正确的。订阅和过滤器只推送已提交的区块，从不出现 `removed: true`。
- gov5：订阅不跨重启补发；回放得到的区块没有事件，用 `eth_getLogs` 查。历史日志查询每次最多 10,000 个块、10,000 条结果。
- rs：不带 `address` 和 `topics` 的日志查询，`latest` 可能多一个未提交的块；需要准确时把 `toBlock` 设成 `safe` 的高度。
- 本链不可打包的交易在提交时直接拒绝，错误码 -32000，报错文本是三条之一：`self-sponsored authorization is not includable on Profile 1`、`legacy transaction without chain id is not includable on Profile 1`、`sender with code or delegation is not includable on Profile 1`。
- gov5 `--rpc.maxfilters` 默认 10000。
- 区块 gas 上限 30,000,000，一个块最多约 1,428 笔普通转账。

## 12. 中止条件和绝不能做的事

**立即中止（任何一条）**
- 任何脚本对 “必须拒绝” 检查没有拒绝。
- 任何节点显示的下限不等于给定的 F（gov5 `operator vote floor`，rs `vote floor   :`，n42-26 `AM43: effective vote floor`）。
- 任何签名（投票、提交投票、提案）的 VIEW ≤ 下限。
- 出现 `vote below floor`、`equivocation`、双签提示、`N42_DEFERRED_MISMATCH`、坏块提示。
- 两个成员在同一 HEIGHT 的区块哈希、stateRoot 或 receiptsRoot 不同。
- 任何节点的计时不是 12000 / 60000。
- rs 出现 `cp1 anchor: REFUSED`，n42-26 出现 `REFUSE`。
- 导入时清单、sha256 或 genesis 不符。
- 交接前发现 gov5 的 2–6 进程、端口或数据目录有任何一项没关干净。
- 充值账户 nonce 不等于预期。
- 走下限：第 7 个成员启动后 4 小时 35 分钟，仍没有下限以上的提交（第 8 节 G3）。
- 注意：走下限时 10 分钟没有新证书、交接后 10 分钟没有提交，都**不是**自己动手重启的理由：不重启，查对端（和下限），上报协调者（第 8 节 G3、H4），由协调者决定是否中止。

**中止的做法**：停下所有验证者，保留全部数据目录、投票记录和日志，上报协调者。**不要降低下限，不要手工改投票记录或数据目录。**

**中止和重来（协调者决定的流程）**
1. 停下全部成员。
2. **绝不用相同或更低的下限启动。**
3. 每把密钥从它的投票记录里读出签过的最高 VIEW，由**上次运行这把密钥的那一家**书面报给协调者，同时确认 “已停，没有进程，端口已关”（三家的 `stop` 都以核对结束：gov5 `stopped: … (no process on the datadir, ports closed)`，rs `stopped and verified (no process, ports closed)`，n42-26 `stop verified (no process on …, ports closed)`）。各家读法：
   - gov5：`OUT=<文件> IDX="…" gov5-n7-launcher.sh maxviews`（maxviews 值 = 最高 VIEW + 1，改动后取离线投票记录和日志的较大者，投票记录读不出就 FAIL；FAIL 时不重来，上报）；手工核对用第 8 节 G6 的读法。新下限 ≥ max(14743496, maxviews 值 + 1)。
   - rs：`rs-n7-launcher.sh votelog <i>`（同样的环境变量），输出 `vote V commit/timeout C …; view W`，max(V, C) 就是这把密钥的最高签名 VIEW。
   - n42-26：脚本停下时在 `$DIR/run.log` 打 `highest signed after stop: vote=… commitvote=… timeout=… floor=… highest=…`；或用第 13 节的读法。
4. 把新的最大值写进 `KEY-VIEWS.md` 的 `MAX_SIGNED_VIEW` 一行（同时改 rs 的 `N7_MAXV` 文件和 n42-26 的 `MAX_SIGNED_VIEW`）。
5. 选一个高于它的下限（第 1 节：比它大的最小的 8 的倍数，或更高）。
6. 每家重做第 4 节的 “必须拒绝” 检查（旧的下限必须被拒绝），并用下面各家的检查方式试一次新下限。
7. 重新启动，用各家带新下限的子命令（见下）。
- 每次重来都要再走一次：从链头的 VIEW 走到新的下限（约每 60 秒 8 个视图）。
- **规则 4（必须遵守）**：gov5 要为密钥 2–6 再 `start`、`restart` 或 `refloor` 之前，上次运行这把密钥的那一家（2–4 是 rs，5–6 是 n42-26）必须已经书面确认 “已停，没有进程，端口已关”，并报了这把密钥的最高 VIEW；新下限高于每一个报上来的 VIEW。反过来，rs 和 n42-26 要启动前，同样要 gov5 的书面确认（规则 1）。三家的 “密钥在用” 门槛互相看不全，不能代替确认。
- 交接后（G5 之后），节点 2–6 已封存，gov5 的任何子命令都不再启动它们。交接后的中止由每把密钥的持有者用自己的启动脚本处理。
- 带新下限启动，各家：
  - **gov5，分两种情况**：
    - 情况 1，中止的那次运行**没有**提交任何高于起点链头的块（比如在走下限时停的）：数据目录里只有超时消息。可以对同一些数据目录用 `refloor`；也可以新建一个 `ROOT`，从 `SRC` 重新 `init`，再用 `start` 带新 FLOOR。
    - 情况 2，中止的那次运行提交过**任何**高于起点链头的块：**绝不从 `SRC` 重新 `init`**（那会用别的块重建已提交的高度）。保留数据目录，用 `refloor`：

```
FLOOR=<F> IDX="…" DRY=1 /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh refloor   # 只检查
FLOOR=<F> IDX="…" /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh refloor
# F 必须高于 MAX_SIGNED_VIEW、高于目录上已有的下限、高于这个目录日志里的每一个 VIEW；节点必须已停、没封存
```

    - `init` 会拒绝新的 `ROOT`，只要以前登记的某个 `ROOT` 里有 `block committed`。`FORCE_INIT=1` 能越过它，只用于测试链或负责人决定之后。
  - **rs**：`start <i> <F>` 对已有投票记录的目录也收新 F，但 F 必须高于 `N7_MAXV` 里的值、≥ 14742944，并且高于投票记录里签过的最高 VIEW（`votelog <i>` 可读）。先用 `check <i> <F>` 试。普通重启仍是 `start <i> none`。
  - **n42-26**：用 `refloor`（同样的环境变量，不带 `BUNDLE`）：

```
FLOOR=<F> … bash /data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh dry refloor   # 只检查
FLOOR=<F> … bash /data/n42-build/release-chain94/manual-inputs-n7/n7-cutover-26.sh refloor
# F ≥ max(MAX_SIGNED_VIEW + 1, 14742944)，≥ 投票记录里的下限，且高于这个目录签过的每一个 VIEW（投票、提交投票、超时）
# 预期日志：AM43: effective vote floor … vote_floor=<F>；脚本启动前把投票记录打进 run.log
```

    - 数据目录必须是导入过的（有 `cp1-anchor.json`），否则删掉 `$DIR/node`，重新做第一次启动。
    - 中止期间链头越过了状态包时，节点先按块追上；状态包太旧、没有成员还能提供那些块时，删掉 `$DIR/node`，用新的状态包和新下限重新做第一次启动。`$DIR/keys` 保留。

**绝不能做的事**
1. **一把密钥在两个进程里运行。** 包括：没收到 gov5 的书面确认时 rs / n42-26 就启动（规则 1）；没收到 rs / n42-26 的书面确认时 gov5 再启动密钥 2–6（规则 4）；封存的目录再启动；同一把密钥在两台主机上。
2. **用更低的下限启动**，或在 “必须拒绝” 检查之前就真正启动。
3. **使用 `--p1-tail-bundle`。**
4. **不带下限恢复一份旧副本**（旧数据目录、冷备份、换机复制的目录）。全新或恢复的目录没有可靠的投票记录，必须带高于这把密钥最高签名 VIEW 的下限。
5. **把演练的数据目录或状态包复制到生产。** 演练数据不离开构建机。
6. 用演练留下的 `cut-p2` 目录或状态包 B2 做上线的起点。起点只能是未动过的 t-final-nowit，或回退时未动过的 t-final。
7. 停任何验证者之前不确认其余成员都在投票；同时重启两个以上。
8. 在 7 个全部运行、验收通过之前对外开放。

## 13. 重启

- **rs**（环境变量同第 8 节 H2）：

```
/data/n42-build/release-chain94/rs-n7-launcher.sh stop <i>
# 按数据目录找到成员的进程，先给验证者发 SIGTERM，再给执行层；各等最多 60 秒，只在卡死时 SIGKILL（演练中 0.13 秒退出）
# 预期最后一行：m<i>: stopped and verified (no process, ports closed)
# 出现 NOT STOPPED（退出码 6）：这个成员可能还持有密钥，不往下做，先找到留下的进程或端口
/data/n42-build/release-chain94/rs-n7-launcher.sh votelog <i>
# 即 python3 -I /data/n42-build/audit-notes/devnet/mxup-votelog.py $N7_ROOT/m<i>/consensus
# 输出 vote V commit/timeout C …; view W；max(V, C) 是这把密钥的最高签名 VIEW
/data/n42-build/release-chain94/rs-n7-launcher.sh start <i> none
# 不带下限，投票记录带着下限；没有投票记录时拒绝
```

  重启后 `cp1 anchor   : present, not used (the consensus journal decides the start)`。

- **n42-26**：`touch $DIR/restart`。脚本发 SIGTERM（约 0.1 秒退出），核对 `stop verified (no process on …, ports closed)`，等 10 秒，用同一数据目录重启，不带 BUNDLE 和 FLOOR，重新读对端文件。出现 `STOP NOT VERIFIED` 时脚本退出 1：先找到列出的进程或端口，这把密钥才能再启动。数据目录导入过但从没启动过时，不带 FLOOR 的启动被拒绝，要用 `refloor`（第 12 节）。停：`touch $DIR/stop`。脚本已经停了（比如主机重启后），先删掉 `$DIR/stop`（如有，它还在时脚本拒绝启动），再用同样的环境变量、不带 BUNDLE 和 FLOOR 运行一次脚本。停后读投票记录（没有进程打开该目录时）：
  - **重启一个已存在的 n42-26 数据目录用 `refloor`**，带 `FLOOR`（≥ 它的 `vote_log` 记录 ＋ 1），**不带 `BUNDLE`**。数据目录已存在时，脚本拒绝没有 `refloor` 的 `FLOOR` 或 `BUNDLE`。先跑 `dry refloor`，再跑 `refloor`（命令见第 12 节）。
  - 三家的下限含义不同（第 4 节）：gov5 的下限也拦截低于它的超时，在记录到的最大值上重复同一条超时是允许的；rs 和 n42-26 的下限只拦截投票、提交投票、提议，超时走独立水位线，同一视图可以重复。三家共同：重启后第一条投票、提交投票、提议必须高于投票记录里同类的最后一条，超时可以等于已进入的视图。rs 启动脚本的下限必须高于每个成员投票记录里的最大值。

```
python3 -I -c "import struct,sys;v=struct.unpack('<4Q',open(sys.argv[1],'rb').read(32));print('vote=%d commitvote=%d timeout=%d floor=%d'%v)" <数据目录>/consensus/vote_log.bin
```

  floor 字段应 ≥ F。每次停或重启后，脚本打 `highest signed after ...: vote=… highest=…`，把这个值报给 gov5 写进 `KEY-VIEWS.md`。
- **gov5**（环境变量同第 8 节 G1）：同一数据目录用 `restart`，不给 FLOOR，投票记录带着下限。重启前确认其余成员都在投票。

```
IDX=<i> /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh stop
# 预期：stopped: <i> (no process on the datadir, ports closed)
IDX=<i> /data/n42-build/release-chain94/manual-inputs-n7/gov5-n7-launcher.sh restart
# 给了 FLOOR、目录没有 FLOOR_SET、或目录已 SEALED，都拒绝
grep -a 'operator vote floor' <目录>/log/n42.log | tail -1        # journalFloor / effectiveFloor
grep -a 'recovering persisted state' <目录>/log/n42.log | tail -1  # 投票记录
```

  （演练脚本 `cut.sh` 每次启动都要求 FLOOR > MAX_SIGNED_VIEW，上线不用。）换了新数据目录（旧副本、冷备份、换机）就不是重启，必须用 `start` 带高于这把密钥最高签名 VIEW 的 FLOOR。
- 演练实测：gov5 m1 22 秒，rs m3 26 秒，n42-26 m5 7 秒（计法见第 10 节第 7 项）。启动脚本演练：rs 33 秒，n42-26 3.3 秒，gov5 9 秒。
- 每次停机后都更新 `KEY-VIEWS.md`。

### 13.1 上线后第一次升级（n42-26）

- 修复按区块号读取的缺陷（PR #151）**不在上线版本 675a9448 里**（按提交祖先关系核对：PR #151 的合并提交 17c9d48b9e05d1fbdf5f4b4bdf0a0321e29fb99f 不是 675a9448 的祖先；缺陷本身没有在 675a9448 上重新演练过。来源 /data/n42-build/mxpin2/launcher-check-final/manual-claims-675a9448.txt，sha256 ec50948a687863d50c6c1b26166cd39c0c8570296fcc9740e1cbf266b3a8eab7）。上线时 “n42-26 不对外提供 RPC” 这条规则有效。
- 上线版本还有第二个只影响 RPC 应答的缺陷（n42-26 2026-12-09 评审发现）：“区块低于快照就回 -32010” 的检查可以被绕过——用服务器接受但检查读不懂的区块号写法（`0X5`、`Earliest`、补零到 64 位的十六进制数），或者用按名字传参的 JSON-RPC 请求。结果是读快照以下的区块不报错，回的是不完整或空的数据。不影响状态和共识。
- **n42-26 的 `consensus_state.json` 绝不在链之间、genesis 之间、成员之间复制，也不手工编辑**（n42-26 2026-12-09 评审发现，上线版本 675a9448 也有）：节点启动时把这个文件里的验证者集合当作验签集合，不与 genesis 的集合比对，文件也没有完整性校验。放错文件的后果是这一个节点用错的集合验签、拒绝正常的消息（区块头的检查仍按 genesis 集合，不会因此接受错的区块）。上线时每个成员都从全新的数据目录启动，脚本已保证；恢复或迁移一个成员时只用它自己的数据目录。修复随后续版本到来。
- n42-26 日志里出现 ERROR `failed to save consensus state` / `failed to persist the view change` / `failed to persist final consensus state on shutdown`，原因写着 `locked_qc.view (w) > current_view (N)` 时：**不需要任何恢复操作，也不要做任何操作**。这表示快照暂时没有重写（上线版本 675a9448 的已知情形，在 675a9448 上未经运行验证（N7 中未出现）；按代码：保存前校验，不合格则不写，磁盘上保留上一个合格快照，重启时不会被拒绝。来源 /data/n42-build/mxpin2/launcher-check-final/manual-claims-675a9448.txt，sha256 ec50948a687863d50c6c1b26166cd39c0c8570296fcc9740e1cbf266b3a8eab7）；节点随时可以重启，重启不会被拒绝；视图越过 w 之后这些行自己停止。期间这个节点不出块。不要复制或编辑 `consensus_state.json`，不要删除 `vote_log.bin` 或 `locked_qc.bin`。如果链在前进而这些行持续好几个视图，按连接问题排查。
- gov5 有同类问题（上线版本 3fc75ccb）：数据库里若被写入一条 “当前验证者集合” 记录，启动时会照它恢复，不与 genesis 比对。2026-12-09 核实：t-final 里**没有**这种记录（当前和待生效的都没有），上线版本在本链上不会自己写入，状态包也不带它；所以只有改动数据目录才会出现。规定相同：gov5 成员的数据目录只来自 t-final-nowit（回退时 t-final）和它自己的运行，不从别的链或别的成员复制数据库文件。rs 不落盘验证者集合，没有这个问题。
- **解除 “n42-26 不对外提供 RPC” 的条件**：升级到的版本必须同时包含 #151 和这个检查的修复（在 n42-26 PR #155 里）。只有 #151 不够。
- 上线后第一次升级到包含 #151 的版本时，每个 n42-26 成员：
  1. SIGTERM 停节点（`touch $DIR/stop`）；
  2. 换程序（新的 `BIN`/`BSHA`）；
  3. 删掉 `$DIR/stop`（它还在时脚本拒绝启动），用同一数据目录再运行脚本，不带 BUNDLE 和 FLOOR（投票记录带着下限）。
- 预期日志只出现一次：`CP1: state history recorded as starting at the pivot`。启动时就地修复数据目录；不重新导入，不用手工操作。
- 之后按区块号读取，从导出点 P 起是准确的；P 以下返回 -32010（state pruned），不再返回空值。
- n42-26 给出的解除条件：只有在这次升级之后，并且抽查 `eth_getCode`、`eth_getStorageAt` 在导出点上与另一家客户端一致之后，才能解除 “不对外提供 RPC”。
- 一次只升级一个成员，等它恢复投票再动下一个（第 12 节第 7 条）。

## 14. 已知问题（与节点数无关，同一版本）

- 手机验证在 Profile 1 上不可用，不要对外承诺。
- 一个停掉的出块者要 12 秒才交出视图。
- 一模一样的超时重发会被 gossip 去重缓存挡住（最长约 96 秒）。
- 全体成员同时启动后，第一个任期可能空过（约 12 秒）。
- n42-26 追块刚结束时可能少投一张票（只少投，不会投错）。
- n42-26（675a9448，从状态包启动）：`eth_getCode`、`eth_getStorageAt`、`eth_call` 按明确区块号读取时静默返回空 / 0（第 11 节）。修复随上线后第一次升级到来（第 13.1 节）。
- n42-26 的 StarHub 端口总会绑定，关不掉；用防火墙挡住（第 8 节 H3）。
- 从状态包（init-snapshot）建出的跟随节点，每次启动都在状态包的头部下限（pivot − 256）处打一条 ERROR `canonical repair: header missing for canonical block, stopping`；`relinked broken canonical mapping` 的 WARN 只在第一次启动时出现。只影响跟随节点，运行时没有影响；修复已排进 gov5 main 的队列（`internal/blockchain.go` 的 `repairCanonicalLinkageOnStartup`）。
- gov5 节点关停时如果正在导入，可能打一条坏块日志。这是已知问题，不是数据损坏；以重启后的核对为准。
- gov5 重启后，池里未打包的类型 4 交易可能丢失，发送方重发即可。
- gov5 静态跳转融合带哈希校验：指标 `n42_evm_fused_view_hash_mismatch_total` 必须为 0，非 0 立即上报。
- gov5 的 Falcon-512 验证可伪造：不要启用 `PQPrecompilesTime`。
- 验证者集合固定，不在 Profile 1 上更换。

- **gov5 共识端口必须用防火墙限定来源**（上线版本 3fc75ccb 的已知问题，2026-12-09 在上线版本代码上测过）：gov5 没有按对端标识限制入站连接，静态对端清单不挡入站。任何能连上 gov5 共识端口的对端，都能让它不经验证就记下一个伪造的超时证书（附在 Vote / CommitVote / Timeout 上，载体本身无效也照记）。后果：不签出任何投票或超时消息，不改变任何投票下限、视图或 `maxviews` 的值；但它能让这个 gov5 节点重启后（任期大于 1 时运行中也会）签发本来应当扣住的、偏低的视图报告。所以：(1) **全部 7 个成员和跟随节点**的共识 p2p 端口（TCP；开了 QUIC 的还有同一端口的 UDP）只对本链其他成员和跟随节点的地址开放，这是上线前检查的一项【运维填写：全部成员和跟随节点共识端口的防火墙规则】。只挡 gov5 自己的端口不够：rs、n42-26 成员和跟随节点会转发签名者序号合法、签名长度正确的消息（不验签名），外部对端只要连得上其中任何一个，伪造的证书就会被转到 gov5。**在修复版本上线之前，本链不接受任何外部节点的 p2p 连接；对外只通过 RPC 提供服务**（第 11 节）。(2) **在修复版本上线之前，任何验证者（三家都算，gov5 会向任何对端提供视图报告）都不得在没有自己投票记录的情况下、靠向其他节点询问视图来决定从哪里开始签名**。丢了数据目录的验证者只能按第 12 节的流程带明确的 FLOOR 启动，FLOOR 由运维从自己的多个节点读出的当前视图再加余量得出，并由协调者确认。上线流程本身不受影响：rs 和 n42-26 的启动都带必填的 FLOOR，gov5 的 `restart` 总是带着自己的投票记录。

- **一个作恶成员可以拖慢确认（只影响出块速度，不影响安全；n42-26 读代码得出，未实测；修复只进后续版本）**：成员可以把刚形成的当前视图第一轮证书包在一条更高视图的超时消息里抢先发出，让收到的节点提前离开当前视图，这一视图的确认证书就可能形成不了，区块要等后面的视图才被确认。**不需要是委员会成员，也不需要任何密钥**：2026-12-09 测试确认，把这个证书包在一条签名无效的更高视图消息里（提议、超时消息或证书消息），rs c603986c0 和 n42-26 675a9448 就会离开当前视图（两者都可从网络入口到达）；gov5 3fc75ccb 在承载消息的视图超出 50 个视图的窗口时也会。所以上一条的防火墙规则（全体成员的共识端口只对本链成员开放）是上线的必要条件，不是可选的加固。同一类的另一种做法（2026-12-09 三端测试确认，三个上线版本都受影响）：提议者的签名不覆盖提议里携带的证书，能把消息送到共识端口的节点抢先转发一份把证书换成“有效但过时”的提议副本，收到的成员在这个视图里就不投第一轮票（只会少投票，不会投错票）。同样只影响活性，同样由这条防火墙规则挡住。现象是确认变慢、超时增多；出现时按第 12 节记录并报协调者，不要重启节点。

## 15. 没有实测过的部分

- 所有演练都在一台机器上，所有端口都在本地地址上。跨主机运行从没测过，跨地域网络延迟下的走下限和交接也没有测过。窗口之前必须做跨主机冒烟测试（第 6 节第 0 项）；它只覆盖连通、出块和重启，不覆盖走下限和交接。
- 启动脚本演练（第 6 节第 0b 项）没覆盖：链 94 大小的状态包（由 mxrp 覆盖）；分开的主机；127.0.0.1 以外的地址；gov5 plain 复制 53 GiB。冻结版本的启动脚本只在构建机上对正式输入做过不启动的检查（第 0c 项）。
- gov5 成员从 t-final-nowit 起点：G4 导出状态包和成员用正式密钥出块都没有在这个起点上演练过（N7 用的是完整的 t-final 副本）；做过的是不带密钥的上线版本启动和重启、逐表核对和不启动检查（第 0 节）。出问题按第 0 节的回退做。
- 把密钥和数据目录搬到其他主机后启动。
- 状态包经网络私有渠道传输。
- 做法 A 中链停几个小时后再交接（演练里交接紧接着导出）。

## 16. 待填清单

**【运维填写】（14 项）**
1. 每个成员的主机、运维人（第 2 节）。
2. 窗口日期和开始时间（第 2 节）。
3. 做法 A 中预备结束到窗口的间隔（第 7.1 节）。
4. 密钥和 genesis 搬到主机：谁、何时、什么渠道（第 2 节）。
5. 汇总的对端清单：每个成员的地址、p2p 端口、对端标识（第 5 节）。
6. 每个成员的端口表，包括 n42-26 的 `P_HUB` 和挡住它的防火墙规则（第 6 节第 8 项，第 8 节 H3）。
7. 每个成员的数据目录位置：gov5 `ROOT`、rs `N7_ROOT`、n42-26 `DIR`（第 8 节）。
8. 状态包传输渠道和用时（第 7.1 节，第 8 节 G6）。
9. gov5 主机文件系统（是否支持 reflink）和空闲空间（第 6 节第 7 项）。
10. 跨主机冒烟测试的日期、执行人、结果（第 6 节第 0 项）。
11. 三家在正式主机上重做不启动检查的输出（第 6 节第 0c 项）。
12. 逐块比对时，让一台主机在本地端口上读到 7 个 RPC 的做法（第 10 节第 1 项）。
13. 对外接口：rs 节点和 gov5 跟随节点怎么暴露、地址（第 2、11 节）。
14. n42-26 密钥若带 `0x`：不带 `0x` 的 0600 副本放在哪里（第 3 节）。

**【待填】**
- 无。gov5、rs、n42-26 的待填项已全部填完（2026-12-09）；gov5 改完后在正式输入上重跑的 `check all` 通过（接受 14742944，拒绝 14742938）。
  （以上为 N7 前旧值 14,742,938/14,742,944 的记录。）
  gov5 已在新值上重跑：`check all 14743496` rc 0（35 PASS、7 SKIPPED、0 FAIL），`check all 14743490` 拒绝；输出 /data/n42-build/mxpin2/N7-archive/nostart-check-45154b60.txt。
  rs：rs 已在新值上重跑（启动脚本未改，sha256 272124526c14a62d616b3c301a1c0f47c728e98e6647c288ee612640cb214a9b，`FLOOR_MIN` 仍是 14742944，`peers.txt` 未改；`N7_MAXV` 用 /data/n42-build/mxpin2n7-rs/records/maxv-n7-final.txt，sha256 c8622d96193d35214a7e6b71f33f1834f2be29eb63b8bd05c872792c9d79cdfa，内容 `2|3|4 14743490`，旧的 maxv.txt 已作废）：成员 2、3、4 都是 `check 14743496` PASS（`floor=14743496 max_signed=14743490`），`check 14743490` REFUSE（`floor 14743490 not above MAX_SIGNED_VIEW 14743490 of key <i>`，退出码 2），`N7_TEST_FLOOR_MIN=1` REFUSE（chain 94，退出码 2）。输出 /data/n42-build/mxpin2n7-rs/records/N7-launcher-rerun-final.txt，sha256 a00ff55839f17fb6de0fda1d740300dff312e9a238245ea7eb20a48dcc375c4e。
  n42-26 已在新值上重跑（冻结脚本 b503ec2c…48ab）：`p2pid` 通过；`dry` FLOOR=14743490 → REFUSE（`FLOOR '14743490' below the n7 minimum 14743491`）；`dry` FLOOR=14743496 → `checks ok; minfloor 14743491`；设 `N7_TEST_FLOOR_MIN` 且 genesis 链号为 94 → REFUSE（`N7_TEST_FLOOR_MIN on chain 94`）。输出 /data/n42-build/mxpin2/launcher-check-final/out.txt，sha256 7fa13d9a3e3517bd03c80023958340f1c036f9849b5f74e478a1f17a25a2b350。

**【待负责人决定】**
- 做法 A（预备阶段在窗口之前做，gov5 主机提前持有 7 把密钥文件，链停到窗口）还是做法 B（第 7 节）。
- rs、n42-26 演练目录和原始交易文件的删除范围（第 6.2 节）。
- 最终放行；链何时对外开放（第 10、11 节）。

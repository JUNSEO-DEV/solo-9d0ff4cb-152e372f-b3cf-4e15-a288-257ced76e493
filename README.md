# 备份库密钥轮换演练台

一个 Flask + SQLite 的演示项目：若干备份归档用 `cryptography`（Fernet：
AES-128-CBC + HMAC-SHA256）加密后入库，网页上可以启动密钥轮换、随时下载
原包、暂停单个包的轮换、模拟切换失败、重试，并在全库脱离旧密钥后停用它。
在此之上增加了**加密交接包**：原库入口把选中的归档重新用交接口令加密后
交给恢复机，恢复机凭口令解包、逐份校验通过后才产出 ZIP；原库密钥不出库。

## 功能与规则

- **加密存储**：5 份样例归档（文本/CSV/JSON/Markdown/二进制），明文只存在于
  下载瞬间；库中保存密文与明文 SHA-256，下载时解密并校验哈希。
- **轮换（rewrap）**：旧密钥解密 → 哈希校验 → 新密钥加密 → 新密文回读再校验，
  整个更新在一个 SQLite 事务里，任一步失败都保留原密文、原密钥引用。
  Fernet 每次加密带随机 IV，密文必然变化，但明文与轮换前**逐字节一致**。
- **暂停任一包**：暂停的包不进入待切换队列，始终由旧密钥读取；解除暂停后
  自动补入当前轮次。
- **模拟切换失败**：标记后该包处理时直接判失败，密文与 `key_id` 原样不动，
  状态为 `failed` 并记录错误；已换好的包不受影响，轮次保持 active。
- **重试**：只把 `failed` 的包重新排队（`switched` 的包不会被重复处理）；
  取消故障模拟后重试即可继续。
- **停用旧密钥的硬门槛**（`POST /api/keys/<id>/retire`，任一不满足返回 409）：
  1. 没有任何归档再依赖该密钥；
  2. 没有进行中的轮换轮次（无 pending/failed/仍挂旧密钥的暂停包）；
  3. 停用前逐包用各自当前密钥解密并核对哈希，确认全库可脱离旧密钥解密。
- **页面信息**：每个包当前依赖的密钥、本轮状态、暂停/故障开关、该包本轮
  改写的正文密文字节数；轮次卡片显示全轮累计改写字节数与切换/失败计数。

## 加密交接包（原库 → 恢复机）

值班员在原库网页勾选要交接的归档、输入交接口令，下载一份交接包；恢复机
网页上传交接包和同一口令，全部成员校验通过后才可下载 ZIP。

- **制包前逐份校验**：每份归档都用它**当前依赖的那把密钥**解密并核对库中
  记录的原始 SHA-256。轮换进行中新旧密钥并存、或历史归档分别挂在不同密钥
  上，都能正确制包。**任一归档校验失败就返回 503，不生成任何交接包。**
  轮换与停用旧密钥照常进行，制包不暂停它们。
- **原库密钥留在原库**：交接包内不含任何原库 Fernet 密钥或密钥 ID。交接包
  用口令经 PBKDF2-HMAC-SHA256（60 万轮 + 随机 16 字节盐）派生的 Fernet
  密钥重新加密；恢复机没有原库密钥也解得开。
- **交接包格式**：外层 JSON（`format: backup-handoff-v1`，只含 KDF 参数与
  不透明密文），清单和每份成员都用口令派生密钥加密/认证。清单记录每份归档
  的原文件名、原始 SHA-256、原始字节数、对应密文的 SHA-256 与长度。
- **恢复端全有或全无**：口令错误、缺件（成员数与清单不符）、成员密文损坏、
  清单损坏、外层截断，都会在解包阶段失败；页面只报错，**不返回任何成员
  明文、文件名或部分结果**，也不会生成 ZIP。只有全部成员解密成功且原始
  SHA-256、字节数逐一匹配，才组装 ZIP。
- **ZIP 保留原样**：ZIP 内每份归档用原文件名、原始字节，`STORED` 不压缩；
  解包成功后 ZIP 以一次性令牌暂存（默认 600 秒、只能下载一次），内存中不留
  明文文件。
- **口令处理**：口令只走请求体（页面表单 / JSON body），不进 URL、不写日志、
  不落盘；恢复端口令连续输错 5 次后对该客户端冷却 30 秒。

## 目录结构

```
app/crypto.py     加密/解密/重封装/哈希校验、口令 KDF 原语
app/handoff.py    交接包格式：制包 / 解包 / 全成员校验
app/db.py         SQLite 表结构、种子数据、轮换状态机、停用校验、制包读取
app/worker.py     后台轮换线程（每个 tick 处理一个包，便于观察）
app/web.py        Flask 路由（原库入口：页面 + JSON API + 下载 + 制包）
app/recovery.py   Flask 路由（恢复端入口：上传解包 + ZIP 下载，不接触原库）
app/templates/    index.html（原库）与 recovery.html（恢复端）
tests/selftest.py          轮换演练端到端自测（48 项断言）
tests/handoff_selftest.py  交接包端到端自测（58 项断言）
Dockerfile, docker-compose.yml, requirements.txt, run.py
```

## 用 Docker Compose 启动两个入口

```bash
docker compose up --build
# 原库操作入口:  http://localhost:8000
# 恢复机操作入口: http://localhost:8001   （可用 RECOVERY_PORT 改端口）
```

两个入口是同一镜像的两个服务：

- `archive-vault`：持有 SQLite 库（密文与演示密钥材料），挂载宿主机
  `./data`，用单 worker + 多线程 gunicorn 启动——后台轮换线程与写事务的
  进程内锁依赖单进程模型，请勿把 worker 数调大。
- `recovery-station`：**不挂载 `./data`**、不设 `ARCHIVE_DB_PATH`，根文件
  系统只读，`/tmp` 用 tmpfs；进程只加载 `app.recovery`，不导入原库数据层。

恢复端与交接包走的是两条路：交接包文件与口令请分不同通道交接，不要放在
同一台机器的同一目录或同一个聊天记录里。

## 本地直接运行（无 Docker 时）

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python run.py                       # 原库入口, http://localhost:8000
python -m app.recovery              # 恢复端入口, http://localhost:8001
```

`run.py` 启动原库入口；恢复端用 `python -m app.recovery`（或 gunicorn
`app.recovery:app`）单独启动。两者可以运行在同一台机器上做演练，但恢复端
进程不会读取 `data/archive.db`。

## 自测

```bash
python tests/selftest.py           # 轮换演练：48 项
python tests/handoff_selftest.py   # 交接包：58 项
```

`selftest.py` 覆盖轮换、暂停、失败模拟、停用门槛、重试、两轮轮换与逐字节
一致。`handoff_selftest.py` 起两个真实 HTTP 服务器（原库 + 恢复端），覆盖
制包/解包/ZIP 原文件名原字节一致、交接包不含原库密钥、恢复端独立进程
（原库文件不可用）仍能解包、轮换进行中制包、停用旧密钥后制包、口令错误 /
缺件 / 成员密文损坏 / 清单损坏 / 外层损坏均只报错、任一归档损坏时原库拒绝
制包、ZIP 一次性下载与口令失败冷却。

## API 一览

**原库入口（:8000）**

| 方法 | 路径 | 说明 |
|---|---|---|
| GET  | `/api/state` | 密钥、活动轮次、全部归档状态 |
| POST | `/api/rotation/start` | 生成新密钥并开始一轮轮换 |
| POST | `/api/rotation/retry` | 失败包重新排队 |
| POST | `/api/archives/<id>/pause` | body `{"paused": true/false}` |
| POST | `/api/archives/<id>/fail` | body `{"enabled": true/false}` |
| GET  | `/archives/<id>/download` | 解密下载，内容与原始文件逐字节一致 |
| POST | `/api/keys/<id>/retire` | 满足硬门槛后停用密钥 |
| POST | `/api/handoff/build` | body `{"archive_ids":[...],"passphrase":"..."}`；逐份校验后返回交接包文件 |

**恢复端入口（:8001）**

| 方法 | 路径 | 说明 |
|---|---|---|
| GET  | `/` | 解包页面 |
| POST | `/api/handoff/unpack` | multipart：`package` 文件 + `passphrase`；全成员校验通过返回成员清单与一次性下载链接 |
| GET  | `/api/handoff/download/<token>` | 下载 ZIP（原文件名 + 原始字节），只能下载一次 |

## 已知的演示性质限制（生产前需要替换）

- 密钥材料直接存放在 SQLite 中，生产应换成 KMS/HSM 或用 KEK 封装后存储。
  同样地，交接包的口令校验与加密都发生在同一台原库机器上，生产可改为在
  HSM/KMS 内解密原库密钥、再重新封装交接数据。
- 单进程 + 线程锁串行化写事务；没有做多副本/水平扩展设计。
- 交接包不做来源签名：拿到口令的人可以解开、也可以重新制包；也没有防重放
  与交接审计。口令在线穷举只能靠进程内的短暂冷却抵挡，生产应加限流/WAF。
- 恢复端用一次性内存令牌暂存 ZIP，没有持久化交接历史。
- 没有登录鉴权与审计日志，仅适用于演练环境。


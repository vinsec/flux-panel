# 从原版 Flux Panel 迁移

本文适用于原版 1.4.3 的 **旧面板＋独立 GOST 节点**。账号、用户额度、隧道、转发规则、节点密钥和累计流量都沿用原数据。

建议先迁面板，保留全部旧 GOST 节点。转发入口和客户端配置继续使用原地址。等新面板稳定运行后，再单独安排节点升级和引擎切换。

| 方案 | 适合谁 | 切换时的影响 |
|---|---|---|
| **A 原地换面板，推荐** | 继续使用原服务器、原数据库 | 面板和节点管理连接短暂重连，旧 GOST 持续转发 |
| **B 导出数据，搬到新数据库** | 同时换服务器或重建部署 | 最终备份到新面板启动期间进入维护窗口，旧 GOST 可继续转发 |

两种方案都会保留数据。旧 GOST 定期上报流量，管理连接中断时可能存在少量统计差额，因此不承诺每个字节都严丝合缝。需要迁移节点程序时，已有连接可能中断，客户端需要重连。

## 开始前

1. 找到旧面板目录、它使用的 Compose 文件和 `.env`。原版通常使用 `docker-compose-v4.yml` 或 `docker-compose-v6.yml`。
2. 保存旧镜像和配置，提前构建新镜像。核对域名、端口和 JWT 配置，确保节点仍能访问原管理地址。
3. 暂停用户注册、规则编辑和充值等操作，选好维护时间。先用数据库副本演练，确认登录、旧节点重连和实际转发正常。

以下命令适用于原版 Docker 部署。自行修改过表结构、认证或部署方式的版本，需要先检查兼容性。备份含密码和节点密钥，请保存在私有目录。

## A 原地换面板

整个过程保留原数据库容器和旧 GOST 服务。新面板继承原数据库连接、JWT、端口、网络和时区。

### 1. 准备新程序

将本仓库克隆到一个新目录，进入新目录后执行。把 `OLD` 改成原面板目录，`OLD_FILE` 改成原来使用的 Compose 文件。

```bash
export FLUX_SOURCE_DIR="$(pwd)"
OLD=/opt/flux-panel-old
OLD_FILE="$OLD/docker-compose-v4.yml"
PROJECT=$(docker inspect springboot-backend --format '{{index .Config.Labels "com.docker.compose.project"}}')

LEGACY=(docker compose --project-directory "$OLD" --env-file "$OLD/.env" -p "$PROJECT" -f "$OLD_FILE")
NEXT=("${LEGACY[@]}" -f "$FLUX_SOURCE_DIR/deploy/legacy-compose.yml")

"${NEXT[@]}" config --quiet
"${NEXT[@]}" build backend frontend
```

构建完成后再开始切换。在同一个终端中继续执行后面的命令。

### 2. 停旧面板并做最终备份

```bash
umask 077
BACKUP="$FLUX_SOURCE_DIR/backups/legacy-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP"
cp "$OLD/.env" "$OLD_FILE" "$BACKUP/"
"${LEGACY[@]}" stop backend frontend
"${LEGACY[@]}" exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot --single-transaction --no-tablespaces --set-gtid-purged=OFF "$MYSQL_DATABASE"' \
  > "$BACKUP/database.sql"
test -s "$BACKUP/database.sql"
```

这里停止的是面板服务，节点上的 GOST 继续运行。原版 MySQL 5.7 继续使用，数据库版本可以以后再单独升级。

### 3. 升级数据结构并启动

```bash
"${NEXT[@]}" run --rm --no-deps backend migrate
"${NEXT[@]}" up -d --no-deps --no-build --wait backend frontend
```

打开原面板地址，用原账号登录。核对用户额度、规则数量、累计流量和旧节点状态，再做少量 TCP／UDP 业务验证。验收通过后恢复用户操作。

以后管理这个部署时，要同时使用旧 Compose 文件和本仓库的 `deploy/legacy-compose.yml`，即上面的 `NEXT` 命令。保存好这组命令及新仓库目录。

### 后续更新面板

以后更新这个 Go 面板时，在新仓库目录拉取代码，沿用上面的 `NEXT` 配置。先备份当前数据库、`.env`、Compose 文件和两个面板镜像，再执行以下命令。

```bash
git pull --ff-only
"${NEXT[@]}" build backend frontend
"${NEXT[@]}" stop backend
"${NEXT[@]}" run --rm --no-deps backend migrate
"${NEXT[@]}" up -d --no-deps --no-build --wait backend frontend
```

完成后检查原账号登录、节点和累计流量。失败时恢复本次更新前的面板镜像及部署配置，优先沿用当前数据库。

### 如果失败

```bash
"${NEXT[@]}" stop backend frontend
"${LEGACY[@]}" up -d --no-deps --wait backend frontend
```

这一步切回旧面板程序，并继续使用最新数据库。迁移增加的表和字段保留，避免拿旧快照覆盖切换后已经产生的用量。此回退只适用于本阶段旧 GOST 节点仍全部保留的情况。

## B 导出后迁到新数据库

适合更换面板服务器。旧服务器先保持完整，提前将新仓库和镜像准备好。新服务器需有 Docker Engine 和 Compose v2。

### 1. 取得最终数据

进入维护窗口，按方案 A 第 2 步停止旧面板并导出 `database.sql`。将 SQL、旧 `.env` 和原 Compose 文件安全复制到新服务器。保留旧 GOST 服务。

新面板应继续使用原域名和管理端口。域名更换服务器时，提前降低 DNS TTL，准备好 HTTPS 证书和反向代理配置。

### 2. 配置新部署并恢复

在新仓库目录，将旧 `.env` 复制为当前目录的 `.env`，保留原 JWT 和访问端口。再在文件末尾加入以下配置，使用独立的新数据库卷。

```dotenv
DB_NAME=flux_migrated
DB_USER=flux_migrated
MYSQL_IMAGE=mysql:8.2
MYSQL_VOLUME_NAME=flux_migrated_mysql_data
PANEL_BIND=0.0.0.0
```

保留旧 `DB_PASSWORD`，它会用于创建新数据库用户。`PANEL_BIND` 应与原访问方式一致，使用 IPv6 入口时改为 `[::]`。原来通过反向代理访问的部署，可以使用 `127.0.0.1`。限制服务端口仍按原安全组和防火墙配置处理。

```bash
chmod 600 .env
DC=(docker compose --env-file .env -p flux-migrated -f docker-compose.yml)
"${DC[@]}" build backend frontend
"${DC[@]}" up -d --wait mysql
TABLES=$("${DC[@]}" exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot --batch --skip-column-names "$MYSQL_DATABASE" -e "SHOW TABLES"')
test -z "$TABLES" || { echo '目标数据库已有表，请停止并核对，避免覆盖数据。'; exit 1; }
"${DC[@]}" exec -T mysql sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot "$MYSQL_DATABASE"' \
  < /private/path/database.sql
"${DC[@]}" run --rm --no-deps backend migrate
"${DC[@]}" up -d --no-deps --no-build --wait backend frontend
```

把示例中的 SQL 路径改成实际备份位置。已有数据使用 `migrate`，不加 `--init`。确认登录、数据和实际业务正常后，将原域名切到新面板，等待旧 GOST 重连，再恢复用户操作。

### 如果失败

尚未切换入口时，继续使用旧服务器。新面板开始接收写入后，优先修复新部署；如果需要切回旧面板程序，应让它连接已经迁移、包含最新用量的数据库。不要直接恢复旧快照，也不要同时启动两个面板写入同一数据库。

## 旧 GOST 节点升级为统一 Agent

面板迁移完成后，已接入的旧 GOST 可继续转发和上报流量。新增节点、安装和编辑配置使用统一 Agent。需要换成统一 Agent 时，按下面顺序逐台处理。首次转换涉及手工调整面板数据库，可把下方提示词交给 AI 助手，结合实际部署执行。

1. **备份并准备文件。** 保存原节点、关联隧道和规则记录，备份节点上的 GOST 程序、配置及服务文件，提前准备对应版本的统一 Agent 安装文件。
2. **核对迁移范围。** 检查规则、监听地址和关联隧道两端的兼容性，确定逐节点的转换顺序，安排短暂维护时间。
3. **转换原节点。** 暂停本节点的规则编辑，记录切换时的累计流量，停止旧 GOST。由管理员或 AI 调整原节点及关联隧道的引擎字段，保留原节点 ID、密钥、规则 ID、用户授权、入口地址和业务端口。
4. **安装并接管。** 从原节点的“安装”弹窗复制统一 Agent 命令，在原服务器执行。首次接管选择 **GOST 模式**，检查节点在线、规则完整、TCP／UDP 转发和新增用量。
5. **按需切换 nftables。** 接管稳定后，在“编辑节点”中切换模式。切换会断开已有连接，客户端可重新连接。

累计流量沿用切换前的面板数据，之后继续累计。转换失败时，停止新 Agent 的 `flux-agent`、`flux-kernel` 服务，清理本次迁移创建的转发项，恢复原节点及隧道配置记录，再启动备份的旧 GOST。回退保留当前用量，只恢复相关配置字段。

首次转换需要先完成第 3 步，安装弹窗才会生成统一 Agent 的命令。数据库里的内部节点类型使用 `kernel`，首次转发模式设为 `gost`，两者分别对应“统一 Agent”和“GOST 模式”。

## 给 AI 助手的迁移提示词

<details>
<summary>复制提示词，填写环境后交给 AI 助手</summary>

```text
请协助将原版 Flux Panel 1.4.3 的旧面板＋独立 GOST 节点迁到 https://github.com/vinsec/flux-panel 的 main。
先读取 README.md、deploy/migrate-existing.md、deploy/legacy-compose.yml 和安装脚本，并核对实际部署。

旧面板主机及目录：待填
旧 Compose 文件及 .env 位置：待填
面板域名、管理端口、JWT 和数据库凭据的安全来源：待盘点，不要输出凭据内容
本次选择 A 原地换面板，或 B 导出到新数据库：待填
本次范围：仅迁移面板，或迁移面板后升级指定旧节点（填写节点）：待填
允许维护窗口、最长中断时间、少量业务验证目标：待填

先完成面板迁移并验收，期间保留原独立 GOST 节点、节点密钥、规则、入口和客户端配置。保留账号、权限、额度、ID 和最终备份时点的累计流量。接受管理连接重连和少量统计差额。

先检查版本、Compose 项目名、容器名、实际端口、表结构、数据库字符集和时区。用独立数据库副本演练，禁止测试实例连接真实节点。提前构建镜像，验证备份可恢复，再停止旧面板写入并做最终备份。原地迁移使用旧 Compose 叠加 deploy/legacy-compose.yml；新数据库导入最终 SQL 后只执行 migrate，不加 --init。

确保只有一个面板在写数据库。验收原账号登录、权限和额度、规则和节点身份、旧 GOST 重连、TCP/UDP 业务及新增用量。只使用授权的少量流量，不自动测速或通过收费入口跑量。

如果本次范围包含旧节点升级，面板验收后按本文“旧 GOST 节点升级为统一 Agent”逐台执行。先备份旧服务、节点和隧道记录，准备安装文件，核对监听地址、实际网卡和双端隧道的兼容性。转换原记录时使用统一 Agent 的内部类型 kernel、后端 nftables、首次运行模式 gost，依据当前代码核对关联隧道字段。保留原 ID、密钥、规则、授权和累计用量，先用受管 GOST 恢复转发，再按我指定的模式切换。验收节点在线、规则集合、TCP/UDP 转发、暂停、配额和新增用量。失败则恢复旧节点配置及旧 GOST 服务。

回退保留最新数据库和用量，不能用旧整库覆盖新账单。不能删除数据卷或清空整机防火墙、连接表。仅操作本次范围内的节点。

先给出针对本环境的具体操作、影响、备份位置、验收和回退方案。生产执行按我明确授权的范围进行。结束后报告实际版本和验证结果。
```

</details>

返回 [面板安装](../README.md)。

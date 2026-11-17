# Flux Panel

基于 [原版 Flux Panel](https://github.com/bqlpfy/flux-panel) 的二次开发版本，使用 Go 面板，支持原生 nftables 和 GOST 转发。默认使用原生 nftables，节点可按需要切换模式。

## 使用文档

| 你要做什么 | 看这里 |
|---|---|
| 安装面板 | 本页下面的步骤 |
| 升级已有 Go 面板 | [升级步骤](#升级已有-go-面板) |
| 安装转发节点 | [节点安装](node-agent/README.md) |
| 从旧版本迁移 | [存量迁移](deploy/migrate-existing.md)，含可复制给 AI 助手的提示词 |

## 安装面板

### 1. 准备服务器

准备一台 Debian 12／13 或 Ubuntu 22.04／24.04 服务器和一个指向它的域名，以 root 登录。先安装 Git。面板与节点可以分别部署在不同服务器。

```sh
apt-get update && apt-get install -y git
```

其他 Linux 系统也可以运行面板，需要先自行安装 Docker Engine 和 Compose v2。

### 2. 执行安装

登录面板服务器，执行：

```sh
git clone --branch main --single-branch https://github.com/vinsec/flux-panel.git
cd flux-panel
./panel_install.sh install
```

脚本会从官方软件仓库准备缺少的 Docker Engine、Compose 插件和 OpenSSL，然后构建镜像、生成随机数据库密码和 JWT 配置、创建数据库并启动面板。已有可用 Docker 时直接使用。首次安装需要下载依赖和镜像，请等待命令完成。

新装使用默认端口即可，不需要先手填 `.env`。域名解析、HTTPS 反向代理，以及登录后在“网站配置”填写面板地址，仍需按下面步骤完成。

**这条命令用于新装。已有 Go 面板按下方升级步骤操作，原版用户先看 [迁移说明](deploy/migrate-existing.md)。**

### 3. 配置域名访问

默认前端地址为 `http://127.0.0.1:6366`，只允许本机访问。

在你使用的反向代理管理工具中，新建一个网站：

- 域名：你的面板域名。
- 反向代理目标：`http://127.0.0.1:6366`。
- 开启 HTTPS 和 WebSocket 支持，代理整个网站。

然后在浏览器打开 `https://你的面板域名`。默认账号、密码都是 `admin_user`，首次登录后修改密码。

### 4. 安装节点

面板“网站配置”中填好面板的 HTTPS 地址，然后按 [节点安装](node-agent/README.md) 操作。节点安装文件由面板提供，不需要另外搭建下载站或手填校验值。

## 常用操作

在安装目录中执行：

```sh
./panel_install.sh logs       # 查看面板日志
./panel_install.sh backup     # 备份本脚本创建的内置数据库
```

端口和数据库参数保存在 `.env`，变量说明见 [.env.example](.env.example)。外部数据库使用自己的备份方式。

## 升级已有 Go 面板

以下适用于本页默认脚本安装的 Go 面板。在原安装目录执行，先备份数据库并保留升级前的两个镜像。

```sh
./panel_install.sh backup
docker tag flux-panel-go:local flux-panel-go:before-update
docker tag flux-panel-frontend:local flux-panel-frontend:before-update
git pull --ff-only
./panel_install.sh update
```

SQL 备份保存在 `backups/`。脚本先构建镜像，再短暂停止面板、更新数据库结构并启动。完成后用原账号登录，检查节点在线、规则和累计流量。节点转发继续运行，节点程序的更新见 [节点文档](node-agent/README.md#更新已有统一-agent)。

需要回退面板程序时，可使用刚保留的镜像恢复。

```sh
PANEL_IMAGE=flux-panel-go:before-update FRONTEND_IMAGE=flux-panel-frontend:before-update \
  docker compose -p flux-panel -f docker-compose.yml up -d --no-deps --no-build --wait backend frontend
```

这一步继续使用当前数据库。涉及配置或数据库结构不兼容的版本，按对应版本说明处理。使用自定义镜像、Compose 或外部数据库的部署，沿用原部署参数。从原版原地迁移的部署按 [迁移文档中的更新步骤](deploy/migrate-existing.md#后续更新面板) 操作。

## 性能介绍

同样带宽下减少 CPU 开销，通过内核查找表降低大量规则的匹配负担，同时保留统计、配额与暂停能力。实测数据和实现对比见 **[透明转发重构：性能与实现上的改进](doc/transparent-forwarding-performance.md)**。

本项目保留原项目署名与 [Apache-2.0 许可](LICENSE)。

# codered

Node.js 代理一键部署（CodeRed Cloud），入口 `app.js`，启动脚本 `cr-run.sh`，监听 `PORT`（默认 3000）。

## 订阅节点（`/sub` 订阅共 8 条）

- VLESS-WS、Trojan-WS、SS-none（v2ray-plugin WS，老节点保留兼容）
- VLESS-HTTPUpgrade、Trojan-HTTPUpgrade（路径 `WSPATH-hu`）
- SS aes-128-gcm over WS（路径 `WSPATH-ss`，密码由 UUID 派生）
- **VLESS-XHTTP-H2、VLESS-XHTTP-H3**（路径 `WSPATH-xh`，`type=xhttp&mode=auto`，除 `alpn=h2/h3` 外完全相同；服务端纯 JS 实现，packet-up / stream-up / stream-one 三种模式都接，本地用 Xray 26.11.9 实测通过）

注意：VLESS-Enc 未加——纯 JS 实现需要 ML-KEM-768 握手，Node 自带 crypto 没有，得另引依赖，暂不做。

## 部署

CodeRed 控制台新建 Node.js 项目，上传本仓库文件，环境变量里填 `UUID`、`DOMAIN`，部署即可。`cr-run.sh` 会先 `npm install` 再启动 `app.js`。

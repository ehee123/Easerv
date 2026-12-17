# EaServ

Windows 托盘式 HTTPS 静态网页服务，支持证书管理、访问记录和开机自启。

[产品介绍与下载](https://ehee123.github.io/Easerv/)

配置保存在 `config.json`，字段使用 `easerv_` 前缀：

- `easerv_web_root`：网页根目录
- `easerv_listen_ip`：监听地址
- `easerv_browser_host`：浏览器访问主机名
- `easerv_port`：HTTPS 端口
- `easerv_cert_path` / `easerv_key_path`：证书和私钥路径
- `easerv_auto_start`：是否开机自启

旧版配置字段会在启动时自动迁移为 EaServ 字段，原有配置值会保留。

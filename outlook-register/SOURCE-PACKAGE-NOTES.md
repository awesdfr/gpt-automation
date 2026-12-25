# 源码包说明

打包日期：2026-09-16

## 本次修改

- 从 `webui/frontend/src/views/ProxyPool.vue` 删除“proxyhubProxy ASN 筛选”界面模块及其前端状态、轮询和导入逻辑。
- 从 `webui/frontend/src/api/proxy.js` 删除该页面不再使用的筛选 API 封装。
- 保留“批量导入”“当前代理池”“代理连通性测试”等功能。
- 新增 `webui/frontend/tests/proxy-screening-removed.test.mjs` 回归测试。
- 已重新构建前端，生成文件位于 `webui/static`。

## 安装与构建

```powershell
cd webui/frontend
npm ci
npm run build
```

## 启动

在工程根目录安装 Python 依赖后运行：

```powershell
python start_webui.py --no-browser --host 127.0.0.1 --port 8765
```

## 打包排除项

未包含 `.git`、虚拟环境、`node_modules`、运行数据库、账号数据、日志、缓存和历史备份。

"""控制台登录校验（当前为空实现）。

为什么单独成一个模块
--------------------
`require_session` 原先定义在 `app/server.py`，而 `accounts_ext_api` /
`mailbox_api` / `plan_check_api` / `pool_maintainer` 都在**模块顶层**
`from app.server import require_session`。server.py 末尾又要
`from app.plan_check_api import router` 之类来挂载这些扩展 —— 于是成环：

    先导入 plan_check_api
      -> 顶层 from app.server import require_session
        -> 触发 server.py 完整加载
          -> 末尾 from app.plan_check_api import router
            -> plan_check_api 还卡在自己的第 47 行，router 尚未定义
              -> ImportError: cannot import name 'router' from partially
                 initialized module 'app.plan_check_api'

服务正常启动踩不到（server 先加载完才轮到扩展），但任何「先导入扩展模块」
的独立脚本都会踩，并让该扩展的 router 挂不上。把校验函数挪到这个不依赖
server 的小模块，环就断了。

登录校验的现状
--------------
按运维要求**已关闭**：控制台不再要求口令。函数保留签名，调用点无需改动。

如需恢复登录校验，只改这一个文件即可（原实现见 `app/server.py.pre-noauth-*`
备份），所有调用点会同时生效。
"""
from __future__ import annotations


def require_session(*args, **kwargs) -> None:
    """登录校验占位实现：当前一律放行。

    保留 ``*args, **kwargs`` 是为了让既有的全部调用点（都传 ``paycore_session``）
    不改一行就能继续用。
    """
    return None

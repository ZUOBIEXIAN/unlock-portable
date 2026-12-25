Unlock Portable 桌面版

native\  原生 Win32 版，无 .NET 依赖，约 338 KiB
  构建：双击 native\build.bat（或运行 .\build.ps1）
  EXE：native\release\UnlockPortable-Native.exe
  监控：面板点“监控配置”弹窗配置，可同时监控多个文件夹，窗口可缩到托盘常驻，新增加密文件自动解密；弹窗内可停单个或全部，退出程序即停止。
  命令行：<EXE> --monitor <文件夹> 无界面启动同样的监控；与命令行版共用状态文件，可用 unlock -Ms 查询、unlock -Mx 关闭。

启动时打开面板。设置按钮可选择点 X 时隐藏到托盘或退出；首次关闭会询问。托盘“退出”始终直接退出。设置保存在 %APPDATA%\UnlockPortable。

文件结果显示在面板中。面板任务使用面板进度条；托盘任务显示右下角进度窗，完成 8 秒后关闭。

自测：<EXE> --self-test <加密文件> <对应明文>

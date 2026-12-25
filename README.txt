unlock — PowerShell 便携解密工具（Windows PowerShell 5.1）

一、安装 / 更新
双击顶层 Install.bat。先解压完整部署包再运行，不要在压缩包预览里直接双击。
同一个 BAT 首次安装和覆盖更新共用。不需要管理员权限、联网或 Node.js，
也不永久修改 PowerShell 执行策略。
安装到 %LOCALAPPDATA%\Programs\unlock-cli，并写入当前用户 PATH。
安装完成后关闭旧终端，重新打开 PowerShell，运行 unlock -Help 验证。
BAT 只安装本文件夹里的版本，不会自动联网下载；在线更新见第四节。
安装成功后会清理已确认属于旧版 unlock 的脚本入口（含旧的
@zlhy7/ld-decrypt-tool npm 包，如有）。不卸载 Node.js/npm，不动其他软件；
无法安全清理的会提示保留，不强删。

二、使用
参数顺序：位置参数（源路径、目标路径）在前，其后依次是模式开关（-s/-M）、-W、-NoProgress、监控开关（-Ms/-Mx）。单独的管理命令不带路径，如 unlock -Ms。
unlock "D:\资料\示例.docx"              原位解密单个文件（默认）
unlock "D:\资料"                        递归扫描并原位解密整个文件夹
unlock "D:\资料\示例.docx" "D:\输出.docx"  解密到指定文件（文件已存在则拒绝覆盖）
unlock "D:\资料" "D:\输出目录"           导出到目录，保留相对路径
unlock "D:\资料" -s                     只扫描不写入（-ScanOnly 同效）
unlock "D:\资料" -M                     后台持续监控（扫描解密后常驻，关闭终端不停），新增加密文件自动解密
unlock "D:\资料" -W 8                   并行线程数，默认 4，范围 1-32
unlock -Ms                              查看当前监控目录与进程
unlock -Mx                              关闭监控（不填文件夹关闭全部）
unlock -Help                            查看帮助

不安装也能用：在 bin 文件夹运行 .\unlock.cmd "目标路径"。

三、识别与注意
- 按文件头识别，不按后缀；递归含隐藏文件和子文件夹，不跟随符号链接/重解析点。
- 只支持已验证的格式（版本 9 / RC4 模式）；普通文件跳过，可重复运行。
  损坏或不支持的头部会报错，原文件不动。
- 默认原位替换，重要文件请先备份。解密先写同目录临时文件，核对长度和
  SHA256 后才替换原文件。
- 批量处理时单个失败会继续处理其余文件，最终以非零退出码结束。
  终端进度出现重影时可加 -NoProgress。
- 本格式只有头部 CRC，没有正文校验，工具无法发现任意正文篡改。

四、安装 / 更新
本地安装/更新：取完整部署包解压后，双击 Install.bat。
在线安装/更新（需联网，仅在信任该 GitHub 仓库时执行下面这一行）：
(Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/ZUOBIEXIAN/unlock-portable/main/setup/update.ps1').Content | Invoke-Expression
这一行同时适用于首次安装和覆盖更新：没装过自动安装，装过自动更新到最新版。
它会下载同一份完整最新版部署包，安装后校验文件哈希并删除下载临时目录，
当前 PowerShell 里可直接使用 unlock。

五、文件结构
Install.bat            双击安装/更新入口
README.txt             本说明
bin\unlock.cmd         命令入口（安装时与下面文件一起复制到安装目录）
bin\unlock-core.ps1    识别与解密逻辑
bin\unlock-engine.cs   引擎源码（安装时编译为 DLL；无 DLL 时回落到内嵌源码）
setup\install.ps1      安装、配置 PATH、清理旧版 unlock
setup\update.ps1       在线更新脚本
tests\compatibility.ps1  可选兼容自测：
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\compatibility.ps1
desktop\README.txt     桌面版说明与构建方法

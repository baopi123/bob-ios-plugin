# LUX 高系统 1.02 — StarCore.dylib 五功能复刻（状态）

来源：`LUX高系统（1.02版）.ipa` → `Payload/balls.app/StarCore.dylib`（arm64e, 60 MB）。
目标：把 吐球 / 去皮 / 排名显示 / 过检测 / 修改目标 五个功能按反汇编 1:1 复刻到本插件。

## 代码模块

| 模块 | 文件 | 说明 |
|---|---|---|
| 吐球 | `src/lux_feed.h/.mm` | `_0xCDF937A0` 算法：selfCentroid / mateMother / findNewMateBall / steer_dir / fire_deg / tick 状态机 |
| 吐球数据源 | `src/lux_feed_bind.h/.mm` | il2cpp `GameCoreCenter.BallUpdateList` → `lux_feed::Ball` |
| 去皮 | `src/lux_skin_off.h/.mm` | `SkinShowFilter` 字段 + `toSkinDisable` 等方法名探测 |
| 排名显示 | `src/lux_rank.h/.mm` | `_0x9A30E9F9` HUD state + `_0xEBDE7D8A` screen-space 快照 model |
| 过检测 | `src/lux_antidetect.h/.mm` | BE gate 全局 + `BEBypassAntiCheat` / dlsym 指纹 |
| 修改目标 | `src/lux_target.h/.mm` | pickNearestTeammate / assistTargetCell / mergeTarget 链 |

主循环接入：`scene_controller.mm` tick #8（lux_vg / lux_dual / lux_touch）、#9（lux_feed，opt-in）、#10（lux_skin_off / lux_antidetect，opt-in）。

## 关键常量 / 偏移

- 吐球 key：0xe70f00 3000ms / 0xe70f20 15ms / 0xe70f40 40 / 0xe70f60 27 / 0xe70f80 100 / 0xe70e40 lock / 0xe70e60 2.0s / 0xe6f7be0 matePid
- 吐球阈值：0.5·maxR 门槛、w=max(r,0.001)、radiusLim=max(mr·k,6.0)、timeLim=base+0.05、0.35s 冷却
- 去皮槽：0xb10 SkinShowFilter / 0xb60 toSkinDisable / 0xb68 WidgtInit / 0xb70 SkinWidgtInit / 0xb78 SetIcon
- 过检测：gate = *(u32*)(base+0x38f1990) & *(u32*)(base+0x38f1994)；telemetry = 0x38f18f0
- 修改目标：pickNearestTeammate → isTeammate && ctype∉{4,5} 最近；mergeTarget 4 级链

## 状态

- 反汇编：吐球/修改目标 完成；去皮/排名显示/过检测 部分
- 代码：6 个模块已落（纯逻辑），主循环已接
- 编译验证：**待 push**（GitHub TLS 断连，本地 commit 已排队）


## 编译验证（本地 g++ -fsyntax-only，MinGW）

通过：lux_feed / lux_target / lux_rank / lux_aim / lux_macro / lux_touch / lux_view_guard /
      lux_feed_bind / lux_antidetect（dlfcn 桩）/ lux_be_api（CommonCrypto 桩）
修过：lux_touch.h 三处对 C 数组调用 .empty()/.clear()/.size() → 改成 used_ 判断（commit b557f6e）
未验：lux_dual.mm / lux_hid.mm / scene_controller.mm 等（Foundation/UIKit 依赖，需 macOS）

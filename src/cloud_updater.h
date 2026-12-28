#pragma once
#include <string>

namespace cloud_upd {

// Cloud-updatable symbol & protocol mapping (no IPA rebuild needed on game updates)
struct SymbolMap {
    std::string version                = "builtin-19.6.4";
    std::string spoof_version          = "19.7.6"; // 去强制更新：伪装最新客户端版本号
    std::string notice                 = "已启用去更新与全功能引擎";
    std::string camera_class           = "CameraFollow";
    std::string view_divisor_field     = "viewScale_divisor";
    std::string core_center_class      = "GameCoreCenter";
    std::string joy_dir_field          = "_JostickDir";
    std::string last_nonzero_joy_field = "lastNonZeroJoystickDir";
    std::string send_devide_method     = "SendDevide";
    std::string force_send_move_method = "ForceSendMove";
    std::string res_mgr_class          = "ResManager";
    std::string disable_skin_field     = "IsDisableGameSkin";
    std::string ext_dll_class          = "ExternDllManager";
    std::string send_scene_cmd_method  = "SendSceneCmd";
    int         spit_cmd_id            = 8; // Verified from libts_core & UnityFramework _SendSceneCmd
};

const SymbolMap& symbols();
void load_cached();
void fetch_async(const char* manifest_url);

} // namespace cloud_upd

// Minimal Bambu Studio v02.08.04 networking plugin ABI header.
//
// BBL::PrintParams is passed by value across the dlopen boundary, so its field
// types and order must match libbambu_networking.so 02.08.04.60 verbatim.
#ifndef BAMBU_PRINT_NETWORKING_HPP
#define BAMBU_PRINT_NETWORKING_HPP

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace BBL {

// Error codes returned by bambu_network_start_print.
constexpr int BAMBU_NETWORK_ERR_CANCELED                             = -1;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_REQUEST_PROJECT_ID_FAILED   = -3010;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_CHECK_MD5_FAILED            = -3020;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_UPLOAD_3MF_CONFIG_FAILED    = -3030;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_PUT_NOTIFICATION_FAILED     = -3040;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_GET_NOTIFICATION_TIMEOUT    = -3050;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_GET_NOTIFICATION_FAILED     = -3060;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_FILE_NOT_EXIST              = -3070;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_GET_USER_UPLOAD_FAILED      = -3080;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_FILE_OVER_SIZE              = -3090;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_UPLOAD_3MF_TO_OSS_FAILED    = -3100;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_PATCH_PROJECT_FAILED        = -3110;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_POST_TASK_FAILED            = -3120;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_WAIT_PRINTER_FAILED         = -3130;
constexpr int BAMBU_NETWORK_ERR_PRINT_SP_ENC_FLAG_NOT_READY          = -3140;

typedef std::function<void(int online_login, bool login)> OnUserLoginFn;
typedef std::function<void(std::string topic_str)> OnPrinterConnectedFn;
typedef std::function<void(int status, std::string dev_id, std::string msg)> OnLocalConnectedFn;
typedef std::function<void(int return_code, int reason_code)> OnServerConnectedFn;
typedef std::function<void(std::string dev_id, std::string msg)> OnMessageFn;
typedef std::function<void(unsigned http_code, std::string http_body)> OnHttpErrorFn;
typedef std::function<std::string()> GetCountryCodeFn;
typedef std::function<void(std::string topic)> GetSubscribeFailureFn;
typedef std::function<void(int status, int code, std::string msg)> OnUpdateStatusFn;
typedef std::function<bool()> WasCancelledFn;
typedef std::function<bool(int status, std::string job_info)> OnWaitFn;
typedef std::function<void(std::string dev_info_json_str)> OnMsgArrivedFn;
typedef std::function<void(std::function<void()>)> QueueOnMainFn;
typedef std::function<void(std::string url, int status)> OnServerErrFn;

enum SendingPrintJobStage {
    PrintingStageCreate      = 0,
    PrintingStageUpload      = 1,
    PrintingStageWaiting     = 2,
    PrintingStageSending     = 3,
    PrintingStageRecord      = 4,
    PrintingStageWaitPrinter = 5,
    PrintingStageFinished    = 6,
    PrintingStageERROR       = 7,
    PrintingStageLimit       = 8,
};

struct PrintParams {
    /* basic info */
    std::string     dev_id;
    std::string     task_name;
    std::string     project_name;
    std::string     preset_name;
    std::string     filename;
    std::string     config_filename;
    int             plate_index = 1;
    std::string     ftp_folder;
    std::string     ftp_file;
    std::string     ftp_file_md5;
    std::string     nozzle_mapping;
    std::string     ams_mapping;
    std::string     ams_mapping2;
    std::string     ams_mapping_info;
    std::string     nozzles_info;
    std::string     connection_type;
    std::string     comments;
    int             origin_profile_id = 0;
    int             stl_design_id = 0;
    std::string     origin_model_id;
    std::string     print_type;
    std::string     dst_file;
    std::string     dev_name;

    /* access options */
    std::string     dev_ip;
    bool            use_ssl_for_ftp = false;
    bool            use_ssl_for_mqtt = true;
    std::string     username;
    std::string     password;

    /* user options */
    bool            task_bed_leveling = false;
    bool            task_flow_cali = false;
    bool            task_vibration_cali = false;
    bool            task_layer_inspect = false;
    bool            task_record_timelapse = false;
    bool            task_timelapse_use_internal = false;
    bool            task_use_ams = false;
    std::string     task_bed_type;
    std::string     extra_options;
    int             auto_bed_leveling{ 0 };
    int             auto_flow_cali{ 0 };
    int             auto_offset_cali{ 0 };
    int             extruder_cali_manual_mode{ -1 };
    bool            task_ext_change_assist = false;
    bool            try_emmc_print = false;
    std::string     svc_context;
    std::string     slicer_uid;
    std::string     queue_plate_id;
};

} // namespace BBL

#endif // BAMBU_PRINT_NETWORKING_HPP

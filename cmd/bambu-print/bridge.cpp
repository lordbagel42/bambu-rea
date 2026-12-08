//go:build cgo && linux

#include "bridge.h"
#include "bambu_networking.hpp"

#include <dlfcn.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <thread>

namespace {

using namespace BBL;

using func_check_debug_consistent     = bool (*)(bool);
using func_get_version                = std::string (*)(void);
using func_create_agent               = void* (*)(std::string);
using func_init_log                   = int (*)(void*);
using func_set_config_dir             = int (*)(void*, std::string);
using func_set_cert_file              = int (*)(void*, std::string, std::string);
using func_set_country_code           = int (*)(void*, std::string);
using func_set_extra_http_header      = int (*)(void*, std::map<std::string, std::string>);
using func_start                      = int (*)(void*);
using func_enable_multi_machine       = void (*)(void*, bool);
using func_update_cert                = int (*)(void*);
using func_change_user                = int (*)(void*, std::string);
using func_is_user_login              = bool (*)(void*);
using func_get_user_id                = std::string (*)(void*);
using func_connect_server             = int (*)(void*);
using func_is_server_connected        = bool (*)(void*);
using func_get_user_print_info        = int (*)(void*, unsigned int*, std::string*);
using func_set_user_selected_machine  = int (*)(void*, std::string);
using func_start_subscribe            = int (*)(void*, std::string);
using func_send_message               = int (*)(void*, std::string, std::string, int, int);
using func_install_device_cert        = void (*)(void*, std::string, bool);
using func_start_print                = int (*)(void*, PrintParams, OnUpdateStatusFn, WasCancelledFn, OnWaitFn);
using func_set_on_server_connected_fn = int (*)(void*, OnServerConnectedFn);
using func_set_on_printer_connected_fn = int (*)(void*, OnPrinterConnectedFn);
using func_set_on_message_fn          = int (*)(void*, OnMessageFn);
using func_set_on_user_message_fn     = int (*)(void*, OnMessageFn);
using func_set_on_http_error_fn       = int (*)(void*, OnHttpErrorFn);
using func_set_get_country_code_fn    = int (*)(void*, GetCountryCodeFn);
using func_set_on_subscribe_failure_fn = int (*)(void*, GetSubscribeFailureFn);
using func_set_queue_on_main_fn       = int (*)(void*, QueueOnMainFn);
using func_set_server_callback        = int (*)(void*, OnServerErrFn);

static std::string str_or_empty(const char* s) {
    return s ? std::string(s) : std::string();
}

static void copy_cstr(char* dst, size_t dst_len, const std::string& src) {
    if (dst_len == 0) return;
    size_t n = src.size();
    if (n >= dst_len) n = dst_len - 1;
    if (n > 0) std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

static void emit_event(const char* kind, int stage, int code, const std::string& msg) {
    goOnPrintEvent(const_cast<char*>(kind), stage, code, const_cast<char*>(msg.c_str()));
}

static const char* print_error_name(int code) {
    switch (code) {
        case BAMBU_NETWORK_ERR_CANCELED:                          return "canceled";
        case BAMBU_NETWORK_ERR_PRINT_SP_REQUEST_PROJECT_ID_FAILED:return "request cloud project id failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_CHECK_MD5_FAILED:         return "check 3mf md5 failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_UPLOAD_3MF_CONFIG_FAILED: return "upload config 3mf to S3 failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_PUT_NOTIFICATION_FAILED:  return "notify cloud upload failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_GET_NOTIFICATION_TIMEOUT: return "cloud upload processing timed out";
        case BAMBU_NETWORK_ERR_PRINT_SP_GET_NOTIFICATION_FAILED:  return "cloud upload processing failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_FILE_NOT_EXIST:           return "3mf file does not exist";
        case BAMBU_NETWORK_ERR_PRINT_SP_GET_USER_UPLOAD_FAILED:   return "request print plate upload slot failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_FILE_OVER_SIZE:           return "3mf file exceeds 1 GB limit";
        case BAMBU_NETWORK_ERR_PRINT_SP_UPLOAD_3MF_TO_OSS_FAILED: return "upload print 3mf to S3 failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_PATCH_PROJECT_FAILED:     return "register print plate on cloud project failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_POST_TASK_FAILED:         return "POST /v1/user-service/my/task failed";
        case BAMBU_NETWORK_ERR_PRINT_SP_WAIT_PRINTER_FAILED:      return "printer did not acknowledge print task";
        case BAMBU_NETWORK_ERR_PRINT_SP_ENC_FLAG_NOT_READY:       return "printer encryption state not ready (ENC_FLAG_NOT_READY)";
        default:                                                  return "cloud print error";
    }
}

template <typename T>
static T resolve_sym(void* h, const char* name, std::string& missing) {
    void* p = dlsym(h, name);
    if (!p && missing.empty()) missing = name;
    return reinterpret_cast<T>(p);
}

template <typename T>
static T resolve_opt(void* h, const char* name) {
    return reinterpret_cast<T>(dlsym(h, name));
}

} // namespace

extern "C" {

int bp_run_cloud_print(const bp_request_t* req, bp_result_t* out) {
    std::memset(out, 0, sizeof(*out));
    if (!req || !req->lib_path || !req->dev_id || !req->file_path || !req->user_info_json) {
        copy_cstr(out->error, sizeof(out->error), "missing required request fields");
        return -1;
    }

    void* handle = dlopen(req->lib_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char* dlerr = dlerror();
        copy_cstr(out->error, sizeof(out->error),
                  std::string("dlopen(") + req->lib_path + "): " + (dlerr ? dlerr : "unknown error"));
        return -1;
    }

    std::string missing;
    auto check_debug       = resolve_opt<func_check_debug_consistent>(handle, "bambu_network_check_debug_consistent");
    auto get_version       = resolve_sym<func_get_version>(handle, "bambu_network_get_version", missing);
    auto create_agent      = resolve_sym<func_create_agent>(handle, "bambu_network_create_agent", missing);
    auto set_config_dir    = resolve_sym<func_set_config_dir>(handle, "bambu_network_set_config_dir", missing);
    auto init_log          = resolve_sym<func_init_log>(handle, "bambu_network_init_log", missing);
    auto set_cert_file     = resolve_sym<func_set_cert_file>(handle, "bambu_network_set_cert_file", missing);
    auto set_extra_hdrs    = resolve_sym<func_set_extra_http_header>(handle, "bambu_network_set_extra_http_header", missing);
    auto set_country_code  = resolve_sym<func_set_country_code>(handle, "bambu_network_set_country_code", missing);
    auto start_agent       = resolve_sym<func_start>(handle, "bambu_network_start", missing);
    auto enable_multi      = resolve_opt<func_enable_multi_machine>(handle, "bambu_network_enable_multi_machine");
    auto update_cert       = resolve_opt<func_update_cert>(handle, "bambu_network_update_cert");
    auto change_user       = resolve_sym<func_change_user>(handle, "bambu_network_change_user", missing);
    auto is_user_login     = resolve_sym<func_is_user_login>(handle, "bambu_network_is_user_login", missing);
    auto get_user_id       = resolve_opt<func_get_user_id>(handle, "bambu_network_get_user_id");
    auto connect_server    = resolve_sym<func_connect_server>(handle, "bambu_network_connect_server", missing);
    auto is_server_conn    = resolve_opt<func_is_server_connected>(handle, "bambu_network_is_server_connected");
    auto get_print_info    = resolve_opt<func_get_user_print_info>(handle, "bambu_network_get_user_print_info");
    auto select_machine    = resolve_opt<func_set_user_selected_machine>(handle, "bambu_network_set_user_selected_machine");
    auto start_subscribe   = resolve_opt<func_start_subscribe>(handle, "bambu_network_start_subscribe");
    auto send_message      = resolve_opt<func_send_message>(handle, "bambu_network_send_message");
    auto install_dev_cert  = resolve_opt<func_install_device_cert>(handle, "bambu_network_install_device_cert");
    auto start_print       = resolve_sym<func_start_print>(handle, "bambu_network_start_print", missing);

    auto set_on_srv_conn   = resolve_opt<func_set_on_server_connected_fn>(handle, "bambu_network_set_on_server_connected_fn");
    auto set_on_prn_conn   = resolve_opt<func_set_on_printer_connected_fn>(handle, "bambu_network_set_on_printer_connected_fn");
    auto set_on_message    = resolve_opt<func_set_on_message_fn>(handle, "bambu_network_set_on_message_fn");
    auto set_on_user_msg   = resolve_opt<func_set_on_user_message_fn>(handle, "bambu_network_set_on_user_message_fn");
    auto set_on_http_err   = resolve_opt<func_set_on_http_error_fn>(handle, "bambu_network_set_on_http_error_fn");
    auto set_get_country   = resolve_opt<func_set_get_country_code_fn>(handle, "bambu_network_set_get_country_code_fn");
    auto set_on_sub_fail   = resolve_opt<func_set_on_subscribe_failure_fn>(handle, "bambu_network_set_on_subscribe_failure_fn");
    auto set_queue_main    = resolve_opt<func_set_queue_on_main_fn>(handle, "bambu_network_set_queue_on_main_fn");
    auto set_srv_cb        = resolve_opt<func_set_server_callback>(handle, "bambu_network_set_server_callback");

    if (!missing.empty()) {
        copy_cstr(out->error, sizeof(out->error), "plugin missing symbol: " + missing);
        return -1;
    }

    if (check_debug && !check_debug(false)) {
        copy_cstr(out->error, sizeof(out->error), "plugin debug/release ABI mismatch");
        return -1;
    }

    const std::string plugin_ver = get_version();
    copy_cstr(out->plugin_version, sizeof(out->plugin_version), plugin_ver);
    const std::string expected_prefix = str_or_empty(req->expected_abi_prefix);
    if (!expected_prefix.empty() && plugin_ver.rfind(expected_prefix, 0) != 0) {
        copy_cstr(out->error, sizeof(out->error),
                  "plugin version " + plugin_ver + " does not match compiled ABI " + expected_prefix);
        return -1;
    }

    const std::string data_dir = str_or_empty(req->data_dir);
    const std::string cert_dir = str_or_empty(req->cert_dir);
    const std::string country  = req->country && req->country[0] ? std::string(req->country) : std::string("US");
    const std::string dev_id   = str_or_empty(req->dev_id);

    {
        std::ofstream conf(data_dir + "/BambuStudio.conf");
        conf << "{\"app\":{\"country_code\":\"" << country
             << "\",\"language\":\"en_US\",\"region\":\"" << country << "\"}}\n";
    }

    void* agent = create_agent(data_dir);
    if (!agent) {
        copy_cstr(out->error, sizeof(out->error), "bambu_network_create_agent returned null");
        return -1;
    }

    std::mutex state_mu;
    std::condition_variable state_cv;
    bool server_connected = false;
    int  server_rc = -1;
    bool cert_installed = false;
    bool got_printer_report = false;
    unsigned int last_http_err_code = 0;
    std::string  last_http_err_body;

    if (set_on_srv_conn) {
        set_on_srv_conn(agent, [&](int rc, int reason) {
            std::fprintf(stderr, "bambu-print: server_connected rc=%d reason=%d\n", rc, reason);
            {
                std::lock_guard<std::mutex> lk(state_mu);
                server_connected = true;
                server_rc = rc;
            }
            state_cv.notify_all();
        });
    }
    if (set_on_prn_conn) {
        set_on_prn_conn(agent, [](std::string topic) {
            std::fprintf(stderr, "bambu-print: printer_connected topic=%s\n", topic.c_str());
        });
    }
    if (set_on_message) {
        set_on_message(agent, [&](std::string msg_dev_id, std::string msg) {
            if (msg_dev_id != dev_id) return;
            bool notify = false;
            {
                std::lock_guard<std::mutex> lk(state_mu);
                if (msg == "device_cert_installed") {
                    std::fprintf(stderr, "bambu-print: device_cert_installed for %s\n", msg_dev_id.c_str());
                    cert_installed = true;
                    notify = true;
                } else if (!msg.empty() && msg[0] == '{') {
                    if (!got_printer_report) {
                        std::fprintf(stderr, "bambu-print: received first printer report (%zu bytes)\n", msg.size());
                    }
                    got_printer_report = true;
                    notify = true;
                }
            }
            if (notify) state_cv.notify_all();
        });
    }
    if (set_on_user_msg) {
        set_on_user_msg(agent, [](std::string, std::string) {});
    }
    if (set_on_http_err) {
        set_on_http_err(agent, [&](unsigned int code, std::string body) {
            std::fprintf(stderr, "bambu-print: http_error status=%u body=%.300s\n", code, body.c_str());
            std::lock_guard<std::mutex> lk(state_mu);
            last_http_err_code = code;
            last_http_err_body = body.size() > 400 ? body.substr(0, 400) : body;
        });
    }
    if (set_get_country) {
        set_get_country(agent, [country]() -> std::string { return country; });
    }
    if (set_on_sub_fail) {
        set_on_sub_fail(agent, [](std::string topic) {
            std::fprintf(stderr, "bambu-print: subscribe_failure topic=%s\n", topic.c_str());
        });
    }
    if (set_queue_main) {
        set_queue_main(agent, [](std::function<void()> fn) {
            if (fn) fn();
        });
    }
    if (set_srv_cb) {
        set_srv_cb(agent, [](std::string url, int status) {
            std::fprintf(stderr, "bambu-print: server_callback status=%d url=%.120s\n", status, url.c_str());
        });
    }

    // Mirror Bambu Studio's GUI_App::on_init_network order.
    set_config_dir(agent, data_dir);
    init_log(agent);
    set_cert_file(agent, cert_dir, "slicer_base64.cer");

    std::string client_ver = str_or_empty(req->client_version);
    if (client_ver.empty()) client_ver = plugin_ver;
    std::map<std::string, std::string> hdrs = {
        {"X-BBL-Client-Type",    "slicer"},
        {"X-BBL-Client-Name",    "BambuStudio"},
        {"X-BBL-Client-Version", client_ver},
        {"X-BBL-OS-Type",        "linux"},
        {"X-BBL-OS-Version",     "1.0.0"},
        {"X-BBL-Language",       "en"},
    };
    set_extra_hdrs(agent, hdrs);
    if (enable_multi) enable_multi(agent, false);
    set_country_code(agent, country);

    int rc_start = start_agent(agent);
    if (rc_start != 0) {
        copy_cstr(out->error, sizeof(out->error), "bambu_network_start failed: rc=" + std::to_string(rc_start));
        out->rc = rc_start;
        return -1;
    }

    emit_event("info", 0, 0, "updating Studio app certificate");
    if (update_cert) {
        int rc_cert = update_cert(agent);
        std::fprintf(stderr, "bambu-print: update_cert rc=%d\n", rc_cert);
    }

    int rc_user = change_user(agent, str_or_empty(req->user_info_json));
    if (!is_user_login(agent)) {
        copy_cstr(out->error, sizeof(out->error),
                  "bambu_network_change_user did not establish a logged-in session (rc=" + std::to_string(rc_user) + ")");
        out->rc = rc_user;
        return -1;
    }
    if (get_user_id) {
        std::fprintf(stderr, "bambu-print: logged in uid=%s\n", get_user_id(agent).c_str());
    }

    // Connect cloud MQTT, populate device list, subscribe, and provision device
    // cert/encryption flags so start_print does not fail with -3140.
    emit_event("info", 0, 0, "connecting Bambu cloud session");
    connect_server(agent);
    const int connect_timeout = req->connect_timeout_ms > 0 ? req->connect_timeout_ms : 15000;
    {
        std::unique_lock<std::mutex> lk(state_mu);
        state_cv.wait_for(lk, std::chrono::milliseconds(connect_timeout), [&]() {
            return server_connected || (is_server_conn && is_server_conn(agent));
        });
    }
    if (get_print_info) {
        unsigned int http_code = 0;
        std::string  http_body;
        int rc_pi = get_print_info(agent, &http_code, &http_body);
        std::fprintf(stderr, "bambu-print: get_user_print_info rc=%d http=%u bytes=%zu\n",
                     rc_pi, http_code, http_body.size());
        if (http_code == 401 || http_code == 403) {
            out->rc = rc_pi;
            out->code = static_cast<int>(http_code);
            std::string msg = "Bambu Cloud rejected user session (http " + std::to_string(http_code) + ")";
            if (!http_body.empty()) {
                msg += ": " + (http_body.size() > 300 ? http_body.substr(0, 300) : http_body);
            }
            copy_cstr(out->error, sizeof(out->error), msg);
            return -1;
        }
        // The plugin keys the printer's encryption state off this bind list, so
        // without it start_print can only fail later with -3140.
        if (rc_pi != 0) {
            out->rc = rc_pi;
            copy_cstr(out->error, sizeof(out->error),
                      "could not list the account's printers (rc=" + std::to_string(rc_pi) +
                      " http=" + std::to_string(http_code) + "); check the helper can reach api.bambulab.com over TLS");
            return -1;
        }
        if (http_body.find("\"dev_id\":\"" + dev_id + "\"") == std::string::npos) {
            out->code = 404;
            copy_cstr(out->error, sizeof(out->error), "printer " + dev_id + " is not bound to this Bambu account");
            return -1;
        }
    }
    if (select_machine) {
        select_machine(agent, dev_id);
    }
    if (start_subscribe) {
        start_subscribe(agent, "app");
    }
    if (send_message) {
        send_message(agent, dev_id,
                     "{\"pushing\":{\"sequence_id\":\"0\",\"command\":\"pushall\",\"version\":1,\"push_target\":1}}",
                     1, 0);
        send_message(agent, dev_id,
                     "{\"info\":{\"sequence_id\":\"1\",\"command\":\"get_version\"}}",
                     1, 0);
    }
    if (install_dev_cert) {
        install_dev_cert(agent, dev_id, false);
    }

    const int cert_settle = req->cert_settle_ms > 0 ? req->cert_settle_ms : 6000;
    {
        std::unique_lock<std::mutex> lk(state_mu);
        state_cv.wait_for(lk, std::chrono::milliseconds(cert_settle), [&]() {
            return cert_installed && got_printer_report;
        });
    }
    // Brief grace period so internal state updates finish applying.
    std::this_thread::sleep_for(std::chrono::milliseconds(400));

    PrintParams params{};
    params.dev_id                      = dev_id;
    params.task_name                   = str_or_empty(req->task_name);
    params.project_name                = str_or_empty(req->project_name);
    if (params.project_name.empty()) params.project_name = params.task_name;
    if (params.task_name.empty())    params.task_name    = params.project_name;
    params.filename                    = str_or_empty(req->file_path);
    params.config_filename             = req->config_path && req->config_path[0]
                                             ? std::string(req->config_path)
                                             : params.filename;
    params.plate_index                 = req->plate_index > 0 ? req->plate_index : 1;
    params.connection_type             = "cloud";
    params.print_type                  = "from_normal";
    params.use_ssl_for_ftp             = true;
    params.use_ssl_for_mqtt            = true;
    params.task_use_ams                = req->use_ams != 0;
    params.ams_mapping                 = str_or_empty(req->ams_mapping);
    params.ams_mapping2                = str_or_empty(req->ams_mapping2);
    params.ams_mapping_info            = str_or_empty(req->ams_mapping_info);
    params.nozzles_info                = str_or_empty(req->nozzles_info);
    params.nozzle_mapping              = str_or_empty(req->nozzle_mapping);
    params.task_bed_type               = req->bed_type && req->bed_type[0]
                                             ? std::string(req->bed_type)
                                             : std::string("auto");
    params.task_bed_leveling           = req->bed_leveling != 0;
    params.task_flow_cali              = req->flow_cali != 0;
    params.task_vibration_cali         = req->vibration_cali != 0;
    params.task_layer_inspect          = req->layer_inspect != 0;
    params.task_record_timelapse       = req->record_timelapse != 0;
    params.task_timelapse_use_internal = req->timelapse_use_internal != 0;
    params.auto_bed_leveling           = req->auto_bed_leveling;
    params.auto_flow_cali              = req->auto_flow_cali;
    params.auto_offset_cali            = req->auto_offset_cali;
    params.extruder_cali_manual_mode   = -1;

    std::mutex print_mu;
    int last_stage = 0;
    int last_code = 0;
    std::string last_msg;
    std::string captured_job_info;

    auto on_update = [&](int stage, int code, std::string msg) {
        {
            std::lock_guard<std::mutex> lk(print_mu);
            last_stage = stage;
            last_code = code;
            if (!msg.empty()) last_msg = msg;
        }
        emit_event("stage", stage, code, msg);
    };
    auto on_cancel = []() -> bool { return false; };
    auto on_wait = [&](int status, std::string job_info) -> bool {
        {
            std::lock_guard<std::mutex> lk(print_mu);
            if (!job_info.empty()) captured_job_info = job_info;
        }
        emit_event("wait", status, 0, job_info);
        // Return true so start_print completes once the cloud task is queued
        // rather than blocking indefinitely for printer ack.
        return true;
    };

    // -3140 is a pre-flight check (nothing is uploaded or created yet): the
    // plugin has not finished reading the printer's encryption state. Studio
    // asks the user to retry; poll for it instead.
    int rc = start_print(agent, params, on_update, on_cancel, on_wait);
    for (int attempt = 1; rc == BAMBU_NETWORK_ERR_PRINT_SP_ENC_FLAG_NOT_READY && attempt <= 10; attempt++) {
        std::fprintf(stderr, "bambu-print: printer encryption state not ready (-3140), waiting (%d/10)\n", attempt);
        if (install_dev_cert) install_dev_cert(agent, dev_id, false);
        if (send_message) {
            send_message(agent, dev_id,
                         "{\"pushing\":{\"sequence_id\":\"2\",\"command\":\"pushall\",\"version\":1,\"push_target\":1}}",
                         1, 0);
        }
        std::this_thread::sleep_for(std::chrono::seconds(3));
        rc = start_print(agent, params, on_update, on_cancel, on_wait);
    }

    out->rc = rc;
    {
        std::lock_guard<std::mutex> lk(print_mu);
        out->stage = last_stage;
        out->code = last_code;
        copy_cstr(out->job_info, sizeof(out->job_info), captured_job_info);
    }

    if (rc == 0) {
        out->ok = 1;
        return 0;
    }

    std::string err_msg = print_error_name(rc);
    err_msg += " (rc=" + std::to_string(rc);
    if (out->code != 0 && out->code != rc) {
        err_msg += ", code=" + std::to_string(out->code);
    }
    err_msg += ")";
    if (!last_msg.empty()) {
        err_msg += ": " + last_msg;
    }
    {
        std::lock_guard<std::mutex> lk(state_mu);
        if (last_http_err_code != 0) {
            err_msg += " [http " + std::to_string(last_http_err_code);
            if (!last_http_err_body.empty()) {
                err_msg += ": " + last_http_err_body;
            }
            err_msg += "]";
        }
    }
    copy_cstr(out->error, sizeof(out->error), err_msg);
    return -1;
}

void bp_fast_exit(int code) {
    std::fflush(stdout);
    std::fflush(stderr);
    _exit(code);
}

} // extern "C"

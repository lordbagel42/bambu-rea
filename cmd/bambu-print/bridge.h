#ifndef BAMBU_PRINT_BRIDGE_H
#define BAMBU_PRINT_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *lib_path;
    const char *expected_abi_prefix;
    const char *cert_dir;
    const char *data_dir;
    const char *country;
    const char *client_version;
    const char *user_info_json;

    const char *dev_id;
    const char *file_path;
    const char *config_path;
    const char *project_name;
    const char *task_name;
    int         plate_index;
    const char *bed_type;

    int         use_ams;
    const char *ams_mapping;
    const char *ams_mapping2;
    const char *ams_mapping_info;
    const char *nozzles_info;
    const char *nozzle_mapping;

    int         bed_leveling;
    int         flow_cali;
    int         vibration_cali;
    int         layer_inspect;
    int         record_timelapse;
    int         timelapse_use_internal;
    int         auto_bed_leveling;
    int         auto_flow_cali;
    int         auto_offset_cali;

    int         connect_timeout_ms;
    int         cert_settle_ms;
    int         print_timeout_ms;
} bp_request_t;

typedef struct {
    int  ok;
    int  rc;
    int  stage;
    int  code;
    char plugin_version[64];
    char job_info[4096];
    char error[1024];
} bp_result_t;

// Callback exported by Go via cgo to stream progress events to stdout.
extern void goOnPrintEvent(char *kind, int stage, int code, char *msg);

// Runs one cloud print job via libbambu_networking.so. Returns 0 on success.
int bp_run_cloud_print(const bp_request_t *req, bp_result_t *out);

// Flushes stdio and terminates with _exit() so libbambu_networking.so's
// background threads do not block shutdown or SIGABRT on dlclose.
void bp_fast_exit(int code);

#ifdef __cplusplus
}
#endif

#endif // BAMBU_PRINT_BRIDGE_H

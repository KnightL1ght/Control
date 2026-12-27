#ifndef DL_ANDROID_FFI_H
#define DL_ANDROID_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct AndroidEngine AndroidEngine;

AndroidEngine* control_engine_new(const char* data_dir, const char* device_salt, uint64_t uptime_ms, uint64_t boot_count);
void control_engine_free(AndroidEngine* engine);
void control_engine_set_tz_offset(AndroidEngine* engine, int32_t offset_secs);
char* control_engine_tick(AndroidEngine* engine, uint64_t uptime_ms, const char* foreground_pkg, int64_t ntp_utc);
char* control_engine_status_json(AndroidEngine* engine);
char* control_engine_state_json(AndroidEngine* engine);
char* control_engine_apply_command(AndroidEngine* engine, const char* cmd_json);
char* control_engine_stage_remote_list(AndroidEngine* engine, const char* list_id, const char* body, const char* etag);
bool control_engine_is_locked(AndroidEngine* engine);
bool control_engine_has_web_rules(AndroidEngine* engine);
bool control_engine_can_uninstall(AndroidEngine* engine);
bool control_engine_check_package(AndroidEngine* engine, const char* pkg);
char* control_engine_check_url(AndroidEngine* engine, const char* url_or_title);
bool control_engine_check_domain(AndroidEngine* engine, const char* domain);
bool control_engine_check_settings_tamper(AndroidEngine* engine, const char* pkg, const char* screen_text);
size_t control_engine_inspect_dns(AndroidEngine* engine, const uint8_t* query_ptr, size_t query_len, uint8_t* out_buf, size_t out_cap);
char* control_extract_tls_sni(const uint8_t* payload_ptr, size_t payload_len);
bool control_is_blocked_doh_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d);
int64_t control_query_sntp_utc(void);
void control_string_free(char* ptr);

#endif

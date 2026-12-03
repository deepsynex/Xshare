#ifndef XSHARE_CORE_H
#define XSHARE_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct XShareHandle XShareHandle;

typedef void (*XShareEventCallback)(const char* event_json, void* user_data);

XShareHandle* xshare_engine_create(const char* config_json);
void xshare_engine_destroy(XShareHandle* handle);

int32_t xshare_engine_start(
    XShareHandle* handle,
    XShareEventCallback callback,
    void* user_data,
    uint16_t* out_quic_port,
    uint16_t* out_tcp_port);

char* xshare_engine_get_device_id_hex(XShareHandle* handle);
char* xshare_engine_list_peers_json(XShareHandle* handle);

int32_t xshare_engine_send_files(
    XShareHandle* handle,
    const char* peer_ids_json,
    const char* file_paths_json,
    char** out_transfer_id_hex);

int32_t xshare_engine_respond_offer(
    XShareHandle* handle,
    const char* transfer_id_hex,
    uint8_t accept);

int32_t xshare_engine_set_paused(
    XShareHandle* handle,
    const char* transfer_id_hex,
    uint8_t paused);

int32_t xshare_engine_inject_peer(
    XShareHandle* handle,
    const char* device_id_hex,
    const char* device_name,
    const char* ip_port,
    uint8_t is_quic);

void xshare_string_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif // XSHARE_CORE_H

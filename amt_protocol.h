/**
 * AMT Protocol Library - C FFI
 *
 * Automatic Multicast Tunneling (RFC 7450) implementation.
 *
 * Usage:
 *   1. Create gateway: amt_gateway_new()
 *   2. Protocol operations: start_discovery, handle_advertisement, etc.
 *   3. Free resources: amt_gateway_free(), amt_buffer_free()
 *
 * Memory Management:
 *   - Gateway handles must be freed with amt_gateway_free()
 *   - AmtBuffer data must be freed with amt_buffer_free()
 *   - Strings from amt_driad_build_query must be freed with amt_string_free()
 */

#ifndef AMT_PROTOCOL_H
#define AMT_PROTOCOL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Types
 * ============================================================================ */

/**
 * Opaque handle to AMT Gateway instance.
 * Created with amt_gateway_new(), freed with amt_gateway_free().
 */
typedef void* amt_gateway_handle_t;

/**
 * Result codes for FFI functions.
 */
typedef enum {
    /** Operation succeeded */
    AMT_RESULT_OK = 0,
    /** Invalid argument provided */
    AMT_RESULT_INVALID_ARGUMENT = 1,
    /** Invalid state for operation */
    AMT_RESULT_INVALID_STATE = 2,
    /** Invalid nonce in response */
    AMT_RESULT_INVALID_NONCE = 3,
    /** No response MAC available */
    AMT_RESULT_NO_RESPONSE_MAC = 4,
    /** Message decode error */
    AMT_RESULT_DECODE_ERROR = 5,
    /** Memory allocation error */
    AMT_RESULT_ALLOCATION_ERROR = 6,
    /** Null pointer provided */
    AMT_RESULT_NULL_POINTER = 7,
    /** No Gateway Address fields from the relay, so no Teardown can be built */
    AMT_RESULT_NO_GATEWAY_ADDRESS = 8,
    /** Unknown error */
    AMT_RESULT_UNKNOWN = 99,
} amt_result_t;

/**
 * Gateway state values.
 */
typedef enum {
    AMT_STATE_IDLE = 0,
    AMT_STATE_DISCOVERING = 1,
    AMT_STATE_REQUESTING = 2,
    AMT_STATE_QUERYING = 3,
    AMT_STATE_ACTIVE = 4,
    AMT_STATE_CLOSED = 5,
} amt_gateway_state_t;

/**
 * Buffer returned from FFI functions.
 * Must be freed with amt_buffer_free().
 */
typedef struct {
    uint8_t* data;
    size_t len;
    size_t capacity;
} amt_buffer_t;

/* ============================================================================
 * Gateway Lifecycle
 * ============================================================================ */

/**
 * Create a new AMT Gateway.
 *
 * @param relay_address Null-terminated C string with relay IP address
 * @param relay_port Relay port (use 0 for default 2268)
 * @param out_handle Pointer to receive gateway handle
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_new(
    const char* relay_address,
    uint16_t relay_port,
    amt_gateway_handle_t* out_handle
);

/**
 * Free an AMT Gateway.
 *
 * @param handle Gateway handle from amt_gateway_new()
 */
void amt_gateway_free(amt_gateway_handle_t handle);

/**
 * Free a buffer returned from FFI functions.
 *
 * @param buffer Buffer to free
 */
void amt_buffer_free(amt_buffer_t buffer);

/* ============================================================================
 * Gateway State
 * ============================================================================ */

/**
 * Get current gateway state.
 *
 * @param handle Gateway handle
 * @return Current state
 */
amt_gateway_state_t amt_gateway_state(amt_gateway_handle_t handle);

/**
 * Get current relay port.
 *
 * @param handle Gateway handle
 * @return Relay port
 */
uint16_t amt_gateway_relay_port(amt_gateway_handle_t handle);

/* ============================================================================
 * Protocol Operations
 * ============================================================================ */

/**
 * Start relay discovery.
 *
 * @param handle Gateway handle
 * @param out_message Pointer to receive encoded message buffer
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_start_discovery(
    amt_gateway_handle_t handle,
    amt_buffer_t* out_message
);

/**
 * Handle relay advertisement response.
 *
 * @param handle Gateway handle
 * @param data Advertisement message bytes
 * @param len Length of data
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_handle_advertisement(
    amt_gateway_handle_t handle,
    const uint8_t* data,
    size_t len
);

/**
 * Request membership.
 *
 * Every call mints a new nonce and a Query answering an earlier one is refused,
 * so retransmit by resending the returned bytes.
 *
 * @param handle Gateway handle
 * @param p_flag Prefer native multicast flag
 * @param out_message Pointer to receive encoded message buffer
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_request_membership(
    amt_gateway_handle_t handle,
    bool p_flag,
    amt_buffer_t* out_message
);

/**
 * Handle membership query response.
 *
 * @param handle Gateway handle
 * @param data Query message bytes
 * @param len Length of data
 * @param out_query_data Pointer to receive IGMP/MLD query data
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_handle_query(
    amt_gateway_handle_t handle,
    const uint8_t* data,
    size_t len,
    amt_buffer_t* out_query_data
);

/**
 * Send membership update.
 *
 * @param handle Gateway handle
 * @param report_data IGMP/MLD report bytes
 * @param report_len Length of report data
 * @param out_message Pointer to receive encoded message buffer
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_send_update(
    amt_gateway_handle_t handle,
    const uint8_t* report_data,
    size_t report_len,
    amt_buffer_t* out_message
);

/**
 * Handle multicast data.
 *
 * @param handle Gateway handle
 * @param data Data message bytes
 * @param len Length of data
 * @param out_packet Pointer to receive IP packet
 * @return AMT_RESULT_OK on success
 */
amt_result_t amt_gateway_handle_data(
    amt_gateway_handle_t handle,
    const uint8_t* data,
    size_t len,
    amt_buffer_t* out_packet
);

/**
 * Send teardown message.
 *
 * The 30-byte RFC 7450 section 5.1.7 Teardown, copying the Request Nonce,
 * Response MAC and Gateway Address fields of the Membership Query behind the
 * last Membership Update (section 5.2.3.7.2).
 *
 * @param handle Gateway handle
 * @param out_message Pointer to receive encoded message buffer
 * @return AMT_RESULT_OK on success; AMT_RESULT_NO_GATEWAY_ADDRESS when that
 *         Query did not set the G flag, i.e. the relay does not support
 *         Teardown and there is nothing to send
 */
amt_result_t amt_gateway_send_teardown(
    amt_gateway_handle_t handle,
    amt_buffer_t* out_message
);

/**
 * Teardown owed after a Membership Query that reported a new gateway endpoint.
 *
 * RFC 7450 section 5.2.3.7.1: when the relay's Membership Query reports a
 * gateway endpoint other than the one the last Membership Update was sent
 * from (a NAT rebinding, say), the relay still forwards to the tunnel at the
 * old one. The returned Teardown names that endpoint, with the nonce and MAC
 * of the Query behind the last Update, so the relay stops that tunnel and not
 * the one the next Update creates. Call after amt_gateway_handle_query and
 * before the amt_gateway_send_update answering that Query, and send the
 * Teardown, if any, to the relay first. The gateway state is unchanged.
 *
 * @param handle Gateway handle
 * @param out_message Pointer to receive the encoded Teardown, or a null
 *        buffer (data NULL, len 0) when none is owed
 * @return AMT_RESULT_OK whether or not a Teardown is owed
 */
amt_result_t amt_gateway_rebind_teardown(
    amt_gateway_handle_t handle,
    amt_buffer_t* out_message
);

/**
 * Reset gateway to idle state.
 *
 * @param handle Gateway handle
 */
void amt_gateway_reset(amt_gateway_handle_t handle);

/* ============================================================================
 * DRIAD Support
 * ============================================================================ */

/**
 * Build DRIAD query name for source address.
 *
 * @param source_address Null-terminated C string with source IP address
 * @param out_query Pointer to receive query name (null-terminated)
 * @return AMT_RESULT_OK on success
 *
 * @note Caller must free the returned string with amt_string_free()
 */
amt_result_t amt_driad_build_query(
    const char* source_address,
    char** out_query
);

/**
 * Free a string returned from FFI functions.
 *
 * @param s String to free
 */
void amt_string_free(char* s);

/* ============================================================================
 * IGMP Report Generation
 * ============================================================================ */

/**
 * Create an IGMPv3 SSM join report with IP encapsulation.
 *
 * Creates a complete IP-encapsulated IGMPv3 membership report for joining
 * a source-specific multicast group.
 *
 * @param source_address Null-terminated C string with multicast source IP (IPv4)
 * @param group_address Null-terminated C string with multicast group IP (IPv4)
 * @param out_report Pointer to receive encoded report buffer
 * @return AMT_RESULT_OK on success
 *
 * @note Caller must free the returned buffer with amt_buffer_free()
 */
amt_result_t amt_igmp_ssm_join(
    const char* source_address,
    const char* group_address,
    amt_buffer_t* out_report
);

/**
 * Create an IGMPv3 multi-group SSM join report with IP encapsulation.
 *
 * Creates a complete IP-encapsulated IGMPv3 membership report for joining
 * multiple source-specific multicast groups from the same source.
 *
 * @param source_address Null-terminated C string with multicast source IP (IPv4)
 * @param group_addresses Array of null-terminated C strings with group IPs
 * @param num_groups Number of groups in the array
 * @param out_report Pointer to receive encoded report buffer
 * @return AMT_RESULT_OK on success
 *
 * @note Caller must free the returned buffer with amt_buffer_free()
 */
amt_result_t amt_igmp_ssm_join_multi(
    const char* source_address,
    const char* const* group_addresses,
    size_t num_groups,
    amt_buffer_t* out_report
);

/* ============================================================================
 * Version Info
 * ============================================================================ */

/**
 * Get library version.
 *
 * @return Null-terminated C string with version (static, do not free)
 */
const char* amt_version(void);

#ifdef __cplusplus
}
#endif

#endif /* AMT_PROTOCOL_H */

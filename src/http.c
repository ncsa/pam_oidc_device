/**
 * @file http.c
 * @brief cURL HTTP network client wrappers, level-filtered syslog reporting, and
 * thread-safe global initialization logic.
 *
 * Provides HTTP client execution for OAuth device authorization, token polling,
 * and OpenID UserInfo queries. Enforces TLS/HTTPS transport security, dynamic response
 * memory management, integer overflow protection, HTTP transport tracing, and
 * thread-safe cURL global state initialization.
 *
 * @project     pam_oidc_device
 * @repository  https://github.com/ncsa/pam_oidc_device
 * @maintainer  National Center for Supercomputing Applications (NCSA)
 * @license     MIT License
 *
 * Copyright (c) 2026 The Board of Trustees of the University of Illinois.
 * SPDX-License-Identifier: MIT
 */

#include "../include/pam_oidc_device.h"
#include "device_flow.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** @brief Maximum formatted length of a single syslog line emitted by pam_oauth_log(). */
#define PAM_OAUTH_LOG_LINE_LEN 8192U

/**
 * @brief Level (and handle) gate for `pam_oauth_log()`, for call sites that must
 *        not build a log line's arguments unless the line will actually be emitted.
 *
 * Mirrors exactly the emission condition inside `pam_oauth_log()`: a message is
 * emitted only when `pamh` is live, the configured level is not `LOGLEVEL_NONE`,
 * and the configured level is at or above the message's required level. Call
 * sites that serialize provider data (e.g. `json_object_to_json_string_ext()`)
 * must gate that work on this predicate: the serialization is a json-c-owned
 * heap copy of (potentially PII-bearing) content that the tree scrub does not
 * cover, so it must be built only when it will be used — and then scrubbed.
 *
 * @param[in] pamh      PAM framework handle context (NULL never logs).
 * @param[in] cfg_level Configured runtime log level threshold.
 * @param[in] msg_level Minimum verbosity level required to emit the message.
 * @return 1 when a `pam_oauth_log()` call with these arguments would emit, 0 otherwise.
 */
int pam_oauth_will_log(const pam_handle_t *pamh, loglevel_t cfg_level, loglevel_t msg_level) {
    return pamh != NULL && cfg_level != LOGLEVEL_NONE && cfg_level >= msg_level;
}

/**
 * @brief Central level-filtered logging wrapper for PAM syslog messages.
 *
 * Emits log output via the PAM syslog API only if `cfg_level` is not `LOGLEVEL_NONE` and
 * `cfg_level` is greater than or equal to the required `msg_level`.
 *
 * The formatted line is escaped before it reaches syslog: every byte outside printable
 * ASCII is replaced with a C-style escape ("\n", "\r", "\t" or "\xHH"). Callers embed
 * untrusted values in log lines (PAM usernames, provider-supplied claim values, error
 * strings); without escaping, control characters in those values could forge or garble
 * syslog records.
 *
 * No log line is ever dropped silently: if the line cannot be rendered (vsnprintf
 * failure) or its escape buffer cannot be allocated, a static marker naming the
 * failure is emitted instead, and the unrendered (potentially untrusted) bytes are
 * scrubbed before return.
 *
 * @param[in] pamh      PAM framework handle context.
 * @param[in] cfg_level Configured runtime log level threshold.
 * @param[in] msg_level Minimum verbosity level required to emit this message.
 * @param[in] priority  syslog priority level (e.g. LOG_ERR, LOG_INFO, LOG_DEBUG).
 * @param[in] fmt       Printf-style format string.
 */
void pam_oauth_log(pam_handle_t *pamh, loglevel_t cfg_level, loglevel_t msg_level, int priority, const char *fmt, ...) {
    if (!pam_oauth_will_log(pamh, cfg_level, msg_level)) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    char line[PAM_OAUTH_LOG_LINE_LEN];
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
    /* `fmt` is a compile-time literal at every call site; untrusted bytes flow only via
     * the argument values, and vsnprintf enforces the length bound. */
    const int n = vsnprintf(line, sizeof(line), fmt, args); // flawfinder: ignore
#pragma GCC diagnostic pop
    va_end(args);
    if (n < 0) {
        /* vsnprintf failed: the rendered content is unreliable, but the audit trail
         * must still record that a log line was attempted (never drop it silently).
         * The unrendered bytes are scrubbed instead of being forwarded. */
        secure_memzero(line, sizeof(line));
        pam_syslog(pamh, priority, "%s", "pam_oidc_device: log line dropped (message rendering error)");
        return;
    }
    const size_t len = (n >= (int)sizeof(line)) ? sizeof(line) - 1U : (size_t)n;
    /* Worst case: every byte becomes a 4-character "\xHH" escape. */
    char *const escaped = malloc((len * 4U) + 1U);
    if (!escaped) {
        /* Allocation failure: emit a static marker so operators can see that log
         * output was attempted but could not be escaped; withhold the original
         * (untrusted) content and scrub it. */
        secure_memzero(line, sizeof(line));
        pam_syslog(pamh, priority, "%s", "pam_oidc_device: log line dropped (escape-buffer allocation failure)");
        return;
    }
    size_t pos = 0U;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)line[i];
        if (c >= 0x20U && c <= 0x7EU) {
            escaped[pos++] = (char)c;
        } else if (c == '\n') {
            escaped[pos++] = '\\';
            escaped[pos++] = 'n';
        } else if (c == '\r') {
            escaped[pos++] = '\\';
            escaped[pos++] = 'r';
        } else if (c == '\t') {
            escaped[pos++] = '\\';
            escaped[pos++] = 't';
        } else {
            (void)snprintf(escaped + pos, 5U, "\\x%02X", (int)c);
            pos += 4U;
        }
    }
    escaped[pos] = '\0';
    /* The escaped message was rendered from (potentially) untrusted values; log it via a
     * literal "%s" so no attacker-supplied byte is ever re-interpreted as a format. */
    pam_syslog(pamh, priority, "%s", escaped);
    secure_memzero(line, sizeof(line));
    secure_memzero(escaped, (len * 4U) + 1U);
    free(escaped);
}

/** @brief POSIX thread once control primitive for atomic cURL initialization. */
static pthread_once_t g_curl_init_once = PTHREAD_ONCE_INIT;

/** @brief Global result status code for libcurl global initialization. */
static int g_curl_init_rc = -1;

/**
 * @brief Thread-safe cURL global initialization worker routine.
 *
 * Invoked once across process threads via `pthread_once`.
 */
static void init_curl_global_impl(void) { g_curl_init_rc = (curl_global_init(CURL_GLOBAL_ALL) == CURLE_OK) ? 0 : -1; }

/**
 * @brief Public interface ensuring thread-safe cURL global initialization.
 *
 * @return 0 on success, -1 on failure.
 */
int oauth_http_global_init(void) {
    (void)pthread_once(&g_curl_init_once, init_curl_global_impl);
    return g_curl_init_rc;
}

/**
 * @brief Libcurl write callback function for receiving incoming response payloads.
 *
 * Dynamically expands memory destination buffer while verifying integer overflow
 * limits and enforcing the maximum response size limit (`MAX_HTTP_RESPONSE_SIZE`).
 *
 * @param[in] contents Pointer to chunk of incoming response data.
 * @param[in] size     Size of individual element in bytes.
 * @param[in] nmemb    Number of elements in chunk.
 * @param[in] userp    Pointer to output http_response_t structure.
 * @return Total bytes processed, or 0 on memory allocation or overflow error.
 */
static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    if (size != 0 && nmemb > SIZE_MAX / size) {
        return 0;
    }
    const size_t realsize = size * nmemb;
    http_response_t *const mem = (http_response_t *)userp;

    if (realsize > MAX_HTTP_RESPONSE_SIZE - mem->size) {
        return 0;
    }

    /* Wipe-safe growth (secure_grow_buffer): a moving growth step scrubs the
     * old block before releasing it, so response bytes (device codes, the
     * access token, UserInfo claims) never linger in freed heap memory. The
     * old allocation is always exactly mem->size + 1 (the payload plus the
     * NUL write_callback appends), so that is the length preserved and
     * scrubbed. */
    char *const grown = secure_grow_buffer(mem->body, mem->size + 1, mem->size + realsize + 1);
    if (!grown) {
        return 0;
    }

    mem->body = grown;
    memcpy(&(mem->body[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->body[mem->size] = 0;

    return realsize;
}

/**
 * @brief URL encodes parameter values per RFC 3986 using cURL.
 *
 * @param[in] curl Active cURL handle.
 * @param[in] str  Input parameter string.
 * @return Heap-allocated encoded string (must be freed using curl_free), or NULL on failure.
 */
char *url_encode_param(CURL *curl, const char *str) {
    if (!curl || !str) {
        return NULL;
    }
    /* The (int) cast is safe: every caller passes a config/JSON-bounded value
     * (provider response payloads are capped at MAX_HTTP_RESPONSE_SIZE), far
     * below INT_MAX, so no length can wrap the int length parameter. */
    return curl_easy_escape(curl, str, (int)strlen(str));
}

/**
 * @brief Clears and frees memory in an HTTP response container.
 *
 * Zeroes body buffer content prior to freeing heap memory.
 *
 * @param[in,out] resp HTTP response structure to cleanse.
 */
void free_http_response(http_response_t *resp) {
    if (resp) {
        if (resp->body) {
            /* Scrub the payload plus its NUL terminator (write_callback always terminates the
             * buffer), matching the module's strlen + 1 scrubbing convention. */
            secure_memzero(resp->body, resp->size + 1);
            free(resp->body);
            resp->body = NULL;
        }
        resp->size = 0;
        resp->status_code = 0;
        resp->curl_code = CURLE_OK;
    }
}

/**
 * @brief Classifies an OAuth token-endpoint HTTP status code as transient/retryable.
 *
 * Returns 1 for HTTP 429 (rate limited) and any 5xx status, which are transient server/gateway
 * conditions and are NOT RFC 8628 OAuth error responses; these should be retried with backoff
 * within the device-authorization deadline. Returns 0 for all other statuses (success,
 * definitive 4xx OAuth errors, redirects, or no response), which the caller handles separately.
 *
 * @param[in] status_code HTTP status code returned by the token endpoint.
 * @return 1 if the status is transient/retryable, 0 otherwise.
 */
int is_retryable_token_http_status(long status_code) {
    return (status_code == 429 || (status_code >= 500 && status_code <= 599)) ? 1 : 0;
}

/**
 * @brief Classifies a parsed OIDC/OAuth discovery document as advertising S256 PKCE.
 *
 * Returns 1 when `doc` is a JSON object whose `code_challenge_methods_supported` member
 * is an array of strings containing the exact value "S256" (case-sensitive, per RFC 7636).
 * Malformed, missing, or non-conforming members conservatively classify as "not
 * advertised". NOTE: this field is defined for the authorization-code flow; it is used
 * here only as a heuristic hint for device-flow PKCE gating (see the header prototype).
 */
int discovery_json_advertises_s256(const struct json_object *doc) {
    if (!doc || json_object_get_type(doc) != json_type_object) {
        return 0;
    }
    struct json_object *arr = NULL;
    if (!json_object_object_get_ex(doc, "code_challenge_methods_supported", &arr)) {
        return 0;
    }
    if (json_object_get_type(arr) != json_type_array) {
        return 0;
    }
    const size_t len = json_object_array_length(arr);
    for (size_t i = 0; i < len; i++) {
        /* JSON_ARRAY_IDX (public header) selects the index type the linked json-c expects. */
        struct json_object *el = json_object_array_get_idx(arr, JSON_ARRAY_IDX(i));
        if (!el || json_object_get_type(el) != json_type_string) {
            continue;
        }
        if (strcmp(json_object_get_string(el), "S256") == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Probes a provider's discovery document once to decide device-flow PKCE gating.
 *
 * Decision matrix (logged on completion so operators can audit the suggestion):
 * - S256 advertised AND `device_authorization_endpoint` present -> PKCE enabled.
 * - S256 advertised but no device-authorization endpoint        -> PKCE disabled (warning).
 * - S256 not advertised                                         -> PKCE disabled, with a
 *   hint that device-flow PKCE is not advertised by standard discovery metadata and
 *   `use_pkce = true` should be set manually once provider support is confirmed.
 * Any transport, HTTP (non-200), or JSON parse failure returns -1 with *supported == 0;
 * callers MUST treat that as "no PKCE" (fail-safe) so a discovery outage never blocks
 * logins. The response body is scrubbed and freed via `free_http_response()`.
 *
 * @param[in]  proxy  Optional outbound HTTPS proxy URL; empty/NULL routes directly.
 */
int discovery_probe_pkce(const char *url, const char *proxy, int *supported, loglevel_t loglevel, pam_handle_t *pamh) {
    if (!url || !supported) {
        return -1;
    }
    *supported = 0;

    http_response_t resp = {0};
    if (http_request("GET", url, NULL, NULL, proxy, 5000L, &resp, loglevel, pamh) != 0 || resp.status_code != 200 ||
        !resp.body) {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_WARNING,
                      "PKCE auto-detection: discovery probe of %s failed (HTTP status %ld); continuing without "
                      "PKCE for this attempt",
                      url, resp.status_code);
        free_http_response(&resp);
        return -1;
    }

    struct json_object *const doc = json_tokener_parse(resp.body);
    free_http_response(&resp);
    if (!doc || json_object_get_type(doc) != json_type_object) {
        if (doc) {
            /* Scrub the provider-supplied tree (array or scalar, possibly with provider-controlled
             * string elements) before release, matching the module-wide scrub-before-put
             * discipline. */
            secure_zero_json_tree(doc);
            json_object_put(doc);
        }
        pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_WARNING,
                      "PKCE auto-detection: discovery document at %s is not a JSON object; continuing without "
                      "PKCE for this attempt",
                      url);
        return -1;
    }

    const bool s256 = discovery_json_advertises_s256(doc) != 0;
    struct json_object *dev_ep = NULL;
    const bool has_device_endpoint = json_object_object_get_ex(doc, "device_authorization_endpoint", &dev_ep) &&
                                     json_object_get_type(dev_ep) == json_type_string;

    if (s256 && has_device_endpoint) {
        *supported = 1;
        pam_oauth_log(pamh, loglevel, LOGLEVEL_INFO, LOG_INFO,
                      "PKCE auto-detection: provider metadata advertises S256 PKCE and a device-authorization "
                      "endpoint; enabling PKCE (RFC 7636) for this attempt. Device-flow PKCE is not advertised "
                      "by a dedicated standard discovery field - re-verify with your provider's documentation");
    } else if (s256) {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_WARNING,
                      "PKCE auto-detection: provider metadata advertises S256 PKCE but no "
                      "device_authorization_endpoint; continuing without PKCE for this attempt");
    } else {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_INFO, LOG_INFO,
                      "PKCE auto-detection: provider metadata does not advertise S256 PKCE support; continuing "
                      "without PKCE for this attempt. If your provider supports device-flow PKCE (see "
                      "examples/README.md), set use_pkce = true to enable it");
    }

    /* Scrub the provider-supplied discovery tree before release, matching the
     * module-wide scrub-before-put discipline. */
    secure_zero_json_tree(doc);
    json_object_put(doc);
    return 0;
}

/**
 * @brief Scrubs then frees a request-header list, zeroing libcurl's private copies.
 *
 * `curl_slist_append()` keeps its own copy of each header string, and
 * `curl_slist_free_all()` frees those copies without zeroing them. The Bearer
 * Authorization header is the one that must not survive in process memory, so every
 * entry's bytes are securely zeroed before the list is released.
 *
 * @param[in] headers Header list (may be NULL).
 */
static void scrub_and_free_slist(struct curl_slist *headers) {
    struct curl_slist *it = headers;
    while (it != NULL) {
        struct curl_slist *const next = it->next;
        if (it->data != NULL) {
            /* strlen + 1: scrub the string bytes AND the terminating NUL,
             * matching the module-wide convention. */
            secure_memzero(it->data, strlen(it->data) + 1);
        }
        it = next;
    }
    curl_slist_free_all(headers);
}

/**
 * @brief Executes an HTTP GET or POST request using libcurl.
 *
 * Configures headers (`Content-Type`, `Accept`, `Authorization: Bearer`), enforces
 * strict TLS/HTTPS transport security on the provider connection (certificate validation
 * via `CURLOPT_SSL_VERIFYPEER`/`CURLOPT_SSL_VERIFYHOST` and a TLS >= 1.2 minimum via
 * `CURLOPT_SSLVERSION`; the TLS leg to a configured proxy is pinned the same way through
 * the separate `CURLOPT_PROXY_SSL_*` options), disables signal handling for multi-threaded
 * safety, logs HTTP transport tracing at LOGLEVEL_VERBOSE, sets request timeouts, and captures response codes.
 *
 * @param[in]  method       HTTP method ("GET" or "POST").
 * @param[in]  url          Target URL endpoint.
 * @param[in]  postfields   URL-encoded request body (for POST requests).
 * @param[in]  bearer_token Access token for Authorization header (optional).
 * @param[in]  proxy        Optional outbound HTTPS proxy URL (validated at config load);
 *                          empty/NULL routes traffic directly. In either case the
 *                          `*_proxy` and `no_proxy`/`NO_PROXY` environment
 *                          variables are never honored.
 * @param[in]  timeout_ms   Request timeout limit in milliseconds.
 * @param[out] resp         Pointer to response object receiving result; zero-initialized by this
 *                          function before any return (success or error), so callers may always
 *                          read `status_code`/`size` and pass it to free_http_response().
 * @param[in]  loglevel     Active syslog verbosity level.
 * @param[in]  pamh         PAM handle context for syslog reporting.
 * @return 0 on transport execution success, -1 on error.
 */
int http_request(const char *method, const char *url, const char *postfields, const char *bearer_token,
                 const char *proxy, long timeout_ms, http_response_t *resp, loglevel_t loglevel, pam_handle_t *pamh) {
    if (!url || !resp || !method) {
        return -1;
    }

    /*
     * Zero the response before any failure path (global init failure, handle
     * allocation failure, setopt failure, ...) so that on EVERY return --
     * success or error -- the caller can safely read `status_code`/`size` and
     * pass the struct to free_http_response() without touching uninitialized
     * memory or freeing a garbage `body` pointer.
     */
    memset(resp, 0, sizeof(http_response_t));

    if (oauth_http_global_init() != 0) {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_ERR, "Global libcurl initialization failed");
        return -1;
    }

    /* HTTP transport tracing during troubleshooting (LOGLEVEL_VERBOSE) */
    pam_oauth_log(pamh, loglevel, LOGLEVEL_VERBOSE, LOG_DEBUG, "HTTP request: method=%s, url=%s, timeout=%ldms", method,
                  url, timeout_ms);
    if (postfields) {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_VERBOSE, LOG_DEBUG, "HTTP POST payload size: %zu bytes",
                      strlen(postfields));
    }
    if (bearer_token) {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_VERBOSE, LOG_DEBUG,
                      "HTTP Request includes Bearer authorization token header");
    }

    CURL *const curl = curl_easy_init();
    if (!curl) {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_ERR, "Failed to initialize easy cURL handle");
        return -1;
    }

    struct curl_slist *headers = NULL;

    /* Set default request content negotiation headers */
    if (strcmp(method, "POST") == 0) {
        struct curl_slist *const tmp = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");
        if (!tmp) {
            scrub_and_free_slist(headers);
            curl_easy_cleanup(curl);
            return -1;
        }
        headers = tmp;
    } else {
        struct curl_slist *const tmp = curl_slist_append(headers, "Accept: application/json");
        if (!tmp) {
            scrub_and_free_slist(headers);
            curl_easy_cleanup(curl);
            return -1;
        }
        headers = tmp;
    }

    /* Add Bearer Authorization header if access token was provided */
    if (bearer_token) {
        /* Sized to hold "Authorization: Bearer <token>" for a token up to MAX_ACCESS_TOKEN_LEN,
         * plus the terminating NUL. The overflow check below is a defensive backstop. */
        char auth_hdr[MAX_ACCESS_TOKEN_LEN + sizeof("Authorization: Bearer ")];
        const int written = snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", bearer_token);
        if (written < 0 || (size_t)written >= sizeof(auth_hdr)) {
            pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_ERR, "Bearer token header exceeds buffer capacity");
            /* Even on the overflow error path, snprintf has already copied a
             * (truncated) prefix of the Bearer token into `auth_hdr`; scrub the
             * stack buffer before returning so that no partial token survives in
             * process memory. The curl slist copy (which only ever holds the
             * successfully-appended, untruncated header) is scrubbed below via
             * scrub_and_free_slist(). */
            secure_memzero(auth_hdr, sizeof(auth_hdr));
            scrub_and_free_slist(headers);
            curl_easy_cleanup(curl);
            return -1;
        }
        struct curl_slist *const tmp = curl_slist_append(headers, auth_hdr);
        secure_memzero(auth_hdr, sizeof(auth_hdr));
        if (!tmp) {
            scrub_and_free_slist(headers);
            curl_easy_cleanup(curl);
            return -1;
        }
        headers = tmp;
    }

    CURLcode err;
#define CHECK_SETOPT(opt, val)                                                                                         \
    do {                                                                                                               \
        err = curl_easy_setopt(curl, opt, val);                                                                        \
        if (err != CURLE_OK) {                                                                                         \
            pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_ERR, "curl_easy_setopt error: %s",                       \
                          curl_easy_strerror(err));                                                                    \
            scrub_and_free_slist(headers);                                                                             \
            curl_easy_cleanup(curl);                                                                                   \
            return -1;                                                                                                 \
        }                                                                                                              \
    } while (0)

    CHECK_SETOPT(CURLOPT_URL, url);
    CHECK_SETOPT(CURLOPT_HTTPHEADER, headers);

    if (strcmp(method, "POST") == 0) {
        CHECK_SETOPT(CURLOPT_POSTFIELDS, postfields ? postfields : "");
    } else {
        CHECK_SETOPT(CURLOPT_HTTPGET, 1L);
    }

    CHECK_SETOPT(CURLOPT_WRITEFUNCTION, write_callback);
    CHECK_SETOPT(CURLOPT_WRITEDATA, (void *)resp);
    CHECK_SETOPT(CURLOPT_TIMEOUT_MS, timeout_ms);
    CHECK_SETOPT(CURLOPT_USERAGENT, MODULE_USER_AGENT);
    CHECK_SETOPT(CURLOPT_NOSIGNAL, 1L);
    CHECK_SETOPT(CURLOPT_FOLLOWLOCATION, 0L);
    /*
     * Proxy handling: when the admin has explicitly configured an [oauth] proxy
     * (an https:// URL, validated at config load), route provider traffic through
     * it; the TLS leg to the proxy is pinned separately below, because the
     * provider-connection TLS options do not cover it. Both proxy routing options
     * are always set explicitly, because the PAM module runs in the calling user's
     * environment under setuid and libcurl otherwise falls back to that
     * environment: an empty CURLOPT_PROXY string
     * overrides the *_proxy environment variables, and an explicitly set empty
     * CURLOPT_NOPROXY string suppresses the no_proxy/NO_PROXY environment
     * variables (libcurl only consults them when CURLOPT_NOPROXY was never
     * set). Honoring any of them would let the caller steer this module's
     * HTTPS traffic or bypass a configured proxy. The proxy URL (which a
     * third-party proxy can observe) is deliberately kept out of the request
     * trace above.
     */
    const char *const proxy_url = (proxy != NULL && proxy[0] != '\0') ? proxy : "";
    CHECK_SETOPT(CURLOPT_PROXY, proxy_url);
    CHECK_SETOPT(CURLOPT_NOPROXY, "");
#if LIBCURL_VERSION_NUM >= 0x073400
    /* CURLOPT_PROXY_SSL_* governs only the TLS session libcurl negotiates to
     * the proxy; the CURLOPT_SSL_* options further down configure only the
     * provider (endpoint) connection. Pin certificate validation and the
     * TLS >= 1.2 minimum on that leg too, so the admin-configured proxy is held
     * to the same bar as the provider. The options are always set (they are
     * inert when no proxy connection is made). The guard mirrors the
     * CURLOPT_SSLVERSION guard below: the options require libcurl >= 7.52 while
     * every supported distro ships >= 7.61, so it is retained only for source
     * portability to older releases. */
    CHECK_SETOPT(CURLOPT_PROXY_SSL_VERIFYPEER, 1L);
    CHECK_SETOPT(CURLOPT_PROXY_SSL_VERIFYHOST, 2L);
    CHECK_SETOPT(CURLOPT_PROXY_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
#endif
    if (proxy_url[0] != '\0') {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_DEBUG, LOG_DEBUG,
                      "HTTPS traffic will be routed via the configured [oauth] proxy");
    }

#if LIBCURL_VERSION_NUM >= 0x075500
    CHECK_SETOPT(CURLOPT_PROTOCOLS_STR, "https");
    CHECK_SETOPT(CURLOPT_REDIR_PROTOCOLS_STR, "https");
#else
    CHECK_SETOPT(CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
    CHECK_SETOPT(CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
#endif

    /* Enforce strict TLS certificate validation and a TLS >= 1.2 minimum protocol
     * version on the provider connection (defense in depth on top of the HTTPS-only
     * restriction above); the proxy connection's TLS leg is pinned separately via
     * the CURLOPT_PROXY_SSL_* options in the proxy block above. */
    CHECK_SETOPT(CURLOPT_SSL_VERIFYPEER, 1L);
    CHECK_SETOPT(CURLOPT_SSL_VERIFYHOST, 2L);
#if LIBCURL_VERSION_NUM >= 0x072000
    /* The guard is a no-op in practice: every supported distro ships libcurl
     * >= 7.61, which supports CURLOPT_SSLVERSION. It is retained for
     * portability of the source to older libcurl releases. */
    CHECK_SETOPT(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
#endif

#undef CHECK_SETOPT

    resp->curl_code = curl_easy_perform(curl);
    if (resp->curl_code == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &resp->status_code);
        pam_oauth_log(pamh, loglevel, LOGLEVEL_VERBOSE, LOG_DEBUG,
                      "HTTP %s %s completed: HTTP status %ld, body size=%zu bytes", method, url, resp->status_code,
                      resp->size);
    } else {
        pam_oauth_log(pamh, loglevel, LOGLEVEL_ERROR, LOG_ERR, "cURL request failed for %s: %s", url,
                      curl_easy_strerror(resp->curl_code));
    }

    scrub_and_free_slist(headers);
    curl_easy_cleanup(curl);

    return (resp->curl_code == CURLE_OK) ? 0 : -1;
}

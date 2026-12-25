#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>

#include "blocklist_engine.h"
#include "dns_packet.h"

static sdns_engine_t *g_engine = NULL;
static pthread_rwlock_t g_lock = PTHREAD_RWLOCK_INITIALIZER;

JNIEXPORT jboolean JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeInit(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_rwlock_wrlock(&g_lock);
    if (!g_engine) {
        g_engine = sdns_engine_create(65536);
    }
    jboolean ok = g_engine != NULL ? JNI_TRUE : JNI_FALSE;
    pthread_rwlock_unlock(&g_lock);
    return ok;
}

JNIEXPORT void JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeReset(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_rwlock_wrlock(&g_lock);
    if (g_engine) {
        sdns_engine_reset(g_engine);
    }
    pthread_rwlock_unlock(&g_lock);
}

JNIEXPORT void JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeDestroy(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    pthread_rwlock_wrlock(&g_lock);
    if (g_engine) {
        sdns_engine_destroy(g_engine);
        g_engine = NULL;
    }
    pthread_rwlock_unlock(&g_lock);
}

JNIEXPORT jlong JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeLoadFile(
    JNIEnv *env, jobject thiz, jstring file_path
) {
    (void)thiz;
    if (!file_path) return -1;
    const char *path = (*env)->GetStringUTFChars(env, file_path, NULL);
    if (!path) return -1;

    pthread_rwlock_wrlock(&g_lock);
    long count = g_engine ? sdns_engine_load_file(g_engine, path) : -1;
    pthread_rwlock_unlock(&g_lock);

    (*env)->ReleaseStringUTFChars(env, file_path, path);
    return (jlong)count;
}

JNIEXPORT jint JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeAddRuleLine(
    JNIEnv *env, jobject thiz, jstring line
) {
    (void)thiz;
    if (!line) return 0;
    const char *c_line = (*env)->GetStringUTFChars(env, line, NULL);
    if (!c_line) return 0;

    pthread_rwlock_wrlock(&g_lock);
    int added = g_engine ? sdns_engine_add_rule_line(g_engine, c_line) : 0;
    pthread_rwlock_unlock(&g_lock);

    (*env)->ReleaseStringUTFChars(env, line, c_line);
    return (jint)added;
}

JNIEXPORT jint JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeAddDomain(
    JNIEnv *env, jobject thiz, jstring domain, jboolean is_allow
) {
    (void)thiz;
    if (!domain) return 0;
    const char *c_domain = (*env)->GetStringUTFChars(env, domain, NULL);
    if (!c_domain) return 0;

    pthread_rwlock_wrlock(&g_lock);
    int added = g_engine ? sdns_engine_add_domain(g_engine, c_domain, is_allow ? 1 : 0) : 0;
    pthread_rwlock_unlock(&g_lock);

    (*env)->ReleaseStringUTFChars(env, domain, c_domain);
    return (jint)added;
}

JNIEXPORT jint JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeCheckDomain(
    JNIEnv *env, jobject thiz, jstring domain
) {
    (void)thiz;
    if (!domain) return SDNS_DECISION_DEFAULT;
    const char *c_domain = (*env)->GetStringUTFChars(env, domain, NULL);
    if (!c_domain) return SDNS_DECISION_DEFAULT;

    pthread_rwlock_rdlock(&g_lock);
    int decision = g_engine ? (int)sdns_engine_check_domain(g_engine, c_domain)
                            : SDNS_DECISION_DEFAULT;
    pthread_rwlock_unlock(&g_lock);

    (*env)->ReleaseStringUTFChars(env, domain, c_domain);
    return (jint)decision;
}

JNIEXPORT jstring JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeParseQueryDomain(
    JNIEnv *env, jobject thiz, jbyteArray packet, jint length
) {
    (void)thiz;
    if (!packet || length <= 0) return NULL;
    jsize arr_len = (*env)->GetArrayLength(env, packet);
    if (length > arr_len) length = arr_len;

    jbyte *buf = (*env)->GetByteArrayElements(env, packet, NULL);
    if (!buf) return NULL;

    sdns_dns_query_t q;
    jstring result = NULL;
    if (sdns_dns_parse_query((const uint8_t *)buf, (size_t)length, &q)) {
        result = (*env)->NewStringUTF(env, q.qname);
    }

    (*env)->ReleaseByteArrayElements(env, packet, buf, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeBuildBlockResponse(
    JNIEnv *env, jobject thiz, jbyteArray packet, jint length, jint sinkhole_mode
) {
    (void)thiz;
    if (!packet || length <= 0) return NULL;
    jsize arr_len = (*env)->GetArrayLength(env, packet);
    if (length > arr_len) length = arr_len;

    jbyte *buf = (*env)->GetByteArrayElements(env, packet, NULL);
    if (!buf) return NULL;

    sdns_dns_query_t q;
    jbyteArray out_array = NULL;
    if (sdns_dns_parse_query((const uint8_t *)buf, (size_t)length, &q)) {
        uint8_t resp[512];
        size_t resp_len = sdns_dns_build_block_response(
            (const uint8_t *)buf,
            (size_t)length,
            &q,
            sinkhole_mode,
            resp,
            sizeof(resp)
        );
        if (resp_len > 0) {
            out_array = (*env)->NewByteArray(env, (jsize)resp_len);
            if (out_array) {
                (*env)->SetByteArrayRegion(env, out_array, 0, (jsize)resp_len, (const jbyte *)resp);
            }
        }
    }

    (*env)->ReleaseByteArrayElements(env, packet, buf, JNI_ABORT);
    return out_array;
}

JNIEXPORT jlongArray JNICALL
Java_com_shielddns_app_engine_NativeDnsEngine_nativeGetStats(JNIEnv *env, jobject thiz) {
    (void)thiz;
    sdns_stats_t stats;
    pthread_rwlock_rdlock(&g_lock);
    sdns_engine_get_stats(g_engine, &stats);
    pthread_rwlock_unlock(&g_lock);

    jlong vals[4] = {
        (jlong)stats.block_count,
        (jlong)stats.allow_count,
        (jlong)stats.arena_bytes,
        (jlong)stats.table_capacity
    };
    jlongArray arr = (*env)->NewLongArray(env, 4);
    if (arr) {
        (*env)->SetLongArrayRegion(env, arr, 0, 4, vals);
    }
    return arr;
}

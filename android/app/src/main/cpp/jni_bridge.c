#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "dl_android_ffi.h"

/*
 * Return Rust UTF-8 C strings as raw jbyteArray instead of NewStringUTF so
 * standard 4-byte UTF-8 emojis (which are not Modified UTF-8) never trigger
 * an ART CheckJNI SIGABRT.
 */
static jbyteArray take_rust_utf8_bytes(JNIEnv* env, char* rust_str) {
    if (rust_str == NULL) {
        return NULL;
    }
    size_t len = strlen(rust_str);
    jbyteArray out = (*env)->NewByteArray(env, (jsize)len);
    if (out != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)len, (const jbyte*)rust_str);
    }
    control_string_free(rust_str);
    return out;
}

JNIEXPORT jlong JNICALL
Java_com_control_app_NativeEngine_nativeInit(
    JNIEnv* env, jclass clazz, jstring dataDir, jstring deviceSalt, jlong uptimeMs, jlong bootCount
) {
    (void)clazz;
    if (dataDir == NULL || deviceSalt == NULL) {
        return 0;
    }
    const char* dir = (*env)->GetStringUTFChars(env, dataDir, NULL);
    if (dir == NULL) {
        return 0;
    }
    const char* salt = (*env)->GetStringUTFChars(env, deviceSalt, NULL);
    if (salt == NULL) {
        (*env)->ReleaseStringUTFChars(env, dataDir, dir);
        return 0;
    }
    AndroidEngine* eng = control_engine_new(dir, salt, (uint64_t)uptimeMs, (uint64_t)bootCount);
    (*env)->ReleaseStringUTFChars(env, dataDir, dir);
    (*env)->ReleaseStringUTFChars(env, deviceSalt, salt);
    return (jlong)(uintptr_t)eng;
}

JNIEXPORT void JNICALL
Java_com_control_app_NativeEngine_nativeFree(JNIEnv* env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    control_engine_free((AndroidEngine*)(uintptr_t)handle);
}

JNIEXPORT void JNICALL
Java_com_control_app_NativeEngine_nativeSetTzOffset(
    JNIEnv* env, jclass clazz, jlong handle, jint offsetSecs
) {
    (void)env;
    (void)clazz;
    control_engine_set_tz_offset((AndroidEngine*)(uintptr_t)handle, (int32_t)offsetSecs);
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeTick(
    JNIEnv* env, jclass clazz, jlong handle, jlong uptimeMs, jstring foregroundPkg, jlong ntpUtc
) {
    (void)clazz;
    const char* fg = foregroundPkg ? (*env)->GetStringUTFChars(env, foregroundPkg, NULL) : NULL;
    char* res = control_engine_tick(
        (AndroidEngine*)(uintptr_t)handle, (uint64_t)uptimeMs, fg, (int64_t)ntpUtc
    );
    if (foregroundPkg && fg) {
        (*env)->ReleaseStringUTFChars(env, foregroundPkg, fg);
    }
    return take_rust_utf8_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeStatusJson(JNIEnv* env, jclass clazz, jlong handle) {
    (void)clazz;
    return take_rust_utf8_bytes(env, control_engine_status_json((AndroidEngine*)(uintptr_t)handle));
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeStateJson(JNIEnv* env, jclass clazz, jlong handle) {
    (void)clazz;
    return take_rust_utf8_bytes(env, control_engine_state_json((AndroidEngine*)(uintptr_t)handle));
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeApplyCommand(
    JNIEnv* env, jclass clazz, jlong handle, jstring cmdJson
) {
    (void)clazz;
    if (cmdJson == NULL) {
        return NULL;
    }
    const char* cmd = (*env)->GetStringUTFChars(env, cmdJson, NULL);
    if (cmd == NULL) {
        return NULL;
    }
    char* res = control_engine_apply_command((AndroidEngine*)(uintptr_t)handle, cmd);
    (*env)->ReleaseStringUTFChars(env, cmdJson, cmd);
    return take_rust_utf8_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeStageRemoteList(
    JNIEnv* env, jclass clazz, jlong handle, jstring listId, jstring body, jstring etag
) {
    (void)clazz;
    if (listId == NULL || body == NULL) {
        return NULL;
    }
    const char* id = (*env)->GetStringUTFChars(env, listId, NULL);
    if (id == NULL) {
        return NULL;
    }
    const char* b = (*env)->GetStringUTFChars(env, body, NULL);
    if (b == NULL) {
        (*env)->ReleaseStringUTFChars(env, listId, id);
        return NULL;
    }
    const char* e = etag ? (*env)->GetStringUTFChars(env, etag, NULL) : NULL;
    char* res = control_engine_stage_remote_list((AndroidEngine*)(uintptr_t)handle, id, b, e);
    (*env)->ReleaseStringUTFChars(env, listId, id);
    (*env)->ReleaseStringUTFChars(env, body, b);
    if (etag && e) {
        (*env)->ReleaseStringUTFChars(env, etag, e);
    }
    return take_rust_utf8_bytes(env, res);
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeIsLocked(JNIEnv* env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    return control_engine_is_locked((AndroidEngine*)(uintptr_t)handle) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeHasWebRules(JNIEnv* env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    return control_engine_has_web_rules((AndroidEngine*)(uintptr_t)handle) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeCanUninstall(JNIEnv* env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    return control_engine_can_uninstall((AndroidEngine*)(uintptr_t)handle) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeCheckPackage(
    JNIEnv* env, jclass clazz, jlong handle, jstring pkg
) {
    (void)clazz;
    if (pkg == NULL) {
        return JNI_FALSE;
    }
    const char* p = (*env)->GetStringUTFChars(env, pkg, NULL);
    if (p == NULL) {
        return JNI_FALSE;
    }
    bool blocked = control_engine_check_package((AndroidEngine*)(uintptr_t)handle, p);
    (*env)->ReleaseStringUTFChars(env, pkg, p);
    return blocked ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeCheckUrl(
    JNIEnv* env, jclass clazz, jlong handle, jstring urlOrTitle
) {
    (void)clazz;
    if (urlOrTitle == NULL) {
        return NULL;
    }
    const char* u = (*env)->GetStringUTFChars(env, urlOrTitle, NULL);
    if (u == NULL) {
        return NULL;
    }
    char* res = control_engine_check_url((AndroidEngine*)(uintptr_t)handle, u);
    (*env)->ReleaseStringUTFChars(env, urlOrTitle, u);
    return take_rust_utf8_bytes(env, res);
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeCheckDomain(
    JNIEnv* env, jclass clazz, jlong handle, jstring domain
) {
    (void)clazz;
    if (domain == NULL) {
        return JNI_FALSE;
    }
    const char* d = (*env)->GetStringUTFChars(env, domain, NULL);
    if (d == NULL) {
        return JNI_FALSE;
    }
    bool blocked = control_engine_check_domain((AndroidEngine*)(uintptr_t)handle, d);
    (*env)->ReleaseStringUTFChars(env, domain, d);
    return blocked ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeCheckSettingsTamper(
    JNIEnv* env, jclass clazz, jlong handle, jstring pkg, jstring screenText
) {
    (void)clazz;
    if (pkg == NULL || screenText == NULL) {
        return JNI_FALSE;
    }
    const char* p = (*env)->GetStringUTFChars(env, pkg, NULL);
    if (p == NULL) {
        return JNI_FALSE;
    }
    const char* t = (*env)->GetStringUTFChars(env, screenText, NULL);
    if (t == NULL) {
        (*env)->ReleaseStringUTFChars(env, pkg, p);
        return JNI_FALSE;
    }
    bool tamper = control_engine_check_settings_tamper((AndroidEngine*)(uintptr_t)handle, p, t);
    (*env)->ReleaseStringUTFChars(env, pkg, p);
    (*env)->ReleaseStringUTFChars(env, screenText, t);
    return tamper ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeInspectDns(
    JNIEnv* env, jclass clazz, jlong handle, jbyteArray queryBytes
) {
    (void)clazz;
    if (queryBytes == NULL) {
        return NULL;
    }
    jsize qlen = (*env)->GetArrayLength(env, queryBytes);
    if (qlen <= 0 || qlen > 1500) {
        return NULL;
    }
    jbyte* qptr = (*env)->GetByteArrayElements(env, queryBytes, NULL);
    if (qptr == NULL) {
        return NULL;
    }
    uint8_t out_buf[1500];
    size_t n = control_engine_inspect_dns(
        (AndroidEngine*)(uintptr_t)handle,
        (const uint8_t*)qptr,
        (size_t)qlen,
        out_buf,
        sizeof(out_buf)
    );
    (*env)->ReleaseByteArrayElements(env, queryBytes, qptr, JNI_ABORT);
    if (n == 0) {
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)n);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte*)out_buf);
    }
    return out;
}

JNIEXPORT jbyteArray JNICALL
Java_com_control_app_NativeEngine_nativeExtractTlsSni(
    JNIEnv* env, jclass clazz, jbyteArray payloadBytes
) {
    (void)clazz;
    if (payloadBytes == NULL) {
        return NULL;
    }
    jsize plen = (*env)->GetArrayLength(env, payloadBytes);
    if (plen <= 0) {
        return NULL;
    }
    jbyte* pptr = (*env)->GetByteArrayElements(env, payloadBytes, NULL);
    if (pptr == NULL) {
        return NULL;
    }
    char* sni = control_extract_tls_sni((const uint8_t*)pptr, (size_t)plen);
    (*env)->ReleaseByteArrayElements(env, payloadBytes, pptr, JNI_ABORT);
    return take_rust_utf8_bytes(env, sni);
}

JNIEXPORT jboolean JNICALL
Java_com_control_app_NativeEngine_nativeIsBlockedDohIpv4(
    JNIEnv* env, jclass clazz, jint a, jint b, jint c, jint d
) {
    (void)env;
    (void)clazz;
    return control_is_blocked_doh_ipv4((uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d)
        ? JNI_TRUE
        : JNI_FALSE;
}

JNIEXPORT jlong JNICALL
Java_com_control_app_NativeEngine_nativeQuerySntpUtc(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    return (jlong)control_query_sntp_utc();
}

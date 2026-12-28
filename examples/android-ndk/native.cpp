#include <jni.h>
#include <array>
#include <memory>
#include "rile.h"

extern "C" JNIEXPORT jstring JNICALL
Java_demo_Features_preview(JNIEnv* env, jclass) {
    return env->NewStringUTF("Free preview");
}

// UTF-8 byte arrays avoid the modified UTF-8 encoding of GetStringUTFChars.
extern "C" JNIEXPORT jbyteArray JNICALL
Java_demo_Features_license(JNIEnv* env, jclass, jobjectArray fields, jboolean activate) {
    if (!fields || env->GetArrayLength(fields) != 7) return nullptr;
    std::array<std::array<uint8_t, 2048>, 7> storage;
    RileStr args[7]{};
    for (int i = 0; i < (activate ? 6 : 7); ++i) {
        auto bytes = static_cast<jbyteArray>(env->GetObjectArrayElement(fields, i));
        if (!bytes) return nullptr;
        auto len = env->GetArrayLength(bytes);
        if (len <= 0 || static_cast<size_t>(len) > storage[i].size()) return nullptr;
        env->GetByteArrayRegion(bytes, 0, len, reinterpret_cast<jbyte*>(storage[i].data()));
        if (env->ExceptionCheck()) return nullptr;
        args[i] = {storage[i].data(), static_cast<size_t>(len)};
    }
    std::unique_ptr<RileClient, decltype(&rile_free)> client(
        rile_new(args[0], args[1], args[2], args[3]), rile_free);
    if (!client) return nullptr;
    uint8_t token[RILE_TOKEN_CAPACITY];
    size_t len = 0;
    if (activate) {
        if (rile_activate(client.get(), args[4], args[5], token, sizeof(token), &len) != RILE_OK)
            return nullptr;
    } else {
        constexpr uint8_t flag[] = "premium.report";
        if (rile_check(client.get(), args[4], args[5], args[6], {flag, sizeof(flag)-1}) != RILE_OK)
            return nullptr;
    }
    auto out = env->NewByteArray(static_cast<jsize>(len));
    if (out && len) env->SetByteArrayRegion(out, 0, len, reinterpret_cast<jbyte*>(token));
    return out;
}

# Keep kotlinx.serialization DTOs and serializers
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class app.antigravity.remote.data.**$$serializer { *; }
-keepclassmembers class app.antigravity.remote.data.** {
    *** Companion;
}
-keepclasseswithmembers class app.antigravity.remote.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class app.antigravity.remote.security.**$$serializer { *; }
-keepclassmembers class app.antigravity.remote.security.** {
    *** Companion;
}
-keepclasseswithmembers class app.antigravity.remote.security.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class app.antigravity.remote.network.**$$serializer { *; }
-keepclassmembers class app.antigravity.remote.network.** {
    *** Companion;
}
-keepclasseswithmembers class app.antigravity.remote.network.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# OkHttp optional platform warnings
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**

# Tink Android crypto (preserve reflective protobuf key templates under R8)
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**
-dontwarn com.google.errorprone.annotations.**

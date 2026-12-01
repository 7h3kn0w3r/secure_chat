# =============================================================================
# Secure Chat — ProGuard / R8 rules (release build)
# =============================================================================

# Flutter embedding
-keep class io.flutter.** { *; }
-keep class io.flutter.embedding.** { *; }
-dontwarn io.flutter.**

# Pigeon / MethodChannel bridge (ADR-001)
-keep class chat.secure.messenger.MessengerBridgeImpl { *; }
-keep class chat.secure.messenger.MainActivity { *; }
-keep class chat.secure.messenger.MessengerNativeApi { *; }
-keepnames class chat.secure.messenger.** { *; }

# Storage core (:journal)
-keep class chat.secure.storage.journal.** { *; }

# BouncyCastle (ADR-004)
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# libsignal
-keep class org.signal.** { *; }
-keep class org.whispersystems.** { *; }
-dontwarn org.signal.**
-dontwarn org.whispersystems.**

# Kotlin coroutines & stdlib
-keepnames class kotlinx.coroutines.** { *; }
-dontwarn kotlinx.coroutines.**
-dontwarn kotlin.**
-keep class kotlin.** { *; }

# Standard JDK/Android warnings
-dontwarn javax.annotation.**
-dontwarn sun.misc.**
-dontwarn java.lang.invoke.**

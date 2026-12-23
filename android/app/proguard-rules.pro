# Keep gomobile bind generated Java/JNI bridge classes and callback interfaces.
-keep class go.** { *; }
-dontwarn go.**
-keep class dev.lgwacker.colabtunnel.mobile.** { *; }

# Keep security (vault/keystore) and self-updater classes reachable via reflection.
-keep class dev.lgwacker.colabtunnel.security.** { *; }
-keep class dev.lgwacker.colabtunnel.updater.** { *; }

# Keep service/foreground-service/Messenger IPC handlers (cross-process Bundle IPC).
-keep class dev.lgwacker.colabtunnel.service.** { *; }

# Keep device-control gate, UI state, audit and accessibility service classes (manifest/reflection).
-keep class dev.lgwacker.colabtunnel.devicecontrol.** { *; }

# Keep AndroidX FileProvider used to share downloaded update APKs.
-keep class androidx.core.content.FileProvider { *; }

# Preserve all native method names and their declaring classes.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

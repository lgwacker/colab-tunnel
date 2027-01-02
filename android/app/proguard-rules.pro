# Keep gomobile bind generated Java/JNI bridge classes and their callback
# interfaces; JNI resolves these names reflectively at runtime.
-keep class go.** { *; }
-dontwarn go.**
-keep class seq.** { *; }
-dontwarn seq.**
-keep class dev.lgwacker.colabtunnel.mobile.** { *; }

# JNI invokes these interface methods on Kotlin implementations; keep exact
# parameter and return descriptors so the generated bridge can call them.
-keepclassmembers class * implements dev.lgwacker.colabtunnel.mobile.StatusListener { public void onStatusChanged(java.lang.String); }
-keepclassmembers class * implements dev.lgwacker.colabtunnel.mobile.DeviceControlHandler { public dev.lgwacker.colabtunnel.mobile.DeviceControlResponse handleDeviceControl(java.lang.String, java.lang.String, byte[]); }

# Preserve all native method names and their declaring classes.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Manifest components (Activities, Services, BroadcastReceivers, ContentProviders
# including androidx FileProvider) are kept automatically by AAPT2-generated
# rules, so no blanket package keeps are needed for them.

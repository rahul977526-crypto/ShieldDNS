# Keep JNI native bridge methods intact under R8
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class com.shielddns.app.engine.NativeDnsEngine { *; }

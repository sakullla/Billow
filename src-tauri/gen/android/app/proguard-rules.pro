# Add project specific ProGuard rules here.
-keep class app.billow.client.BillowVpnBridge { *; }
-keep class app.billow.client.BillowVpnService { *; }
# Rust looks up BillowStatus.publish by exact JNI signature to update the tile,
# widget and VPN notification. Keep both overloads: R8 inlines/removes public
# methods that only native code calls unless their exact signatures are kept.
-keep class app.billow.client.BillowStatus {
    public static void publish(android.content.Context, java.lang.String, java.lang.String, long, long, java.lang.String, java.lang.String);
    public static void publish(android.content.Context, java.lang.String, java.lang.String, long, long, java.lang.String, java.lang.String, java.lang.String, long, java.lang.String);
}
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

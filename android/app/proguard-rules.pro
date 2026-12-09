# Keep JNI native bridge methods intact under R8 minification
-keep class com.control.app.NativeEngine {
    *;
}

# Keep Android components declared in AndroidManifest.xml
-keep class com.control.app.admin.ControlDeviceAdminReceiver { *; }
-keep class com.control.app.accessibility.ControlAccessibilityService { *; }
-keep class com.control.app.vpn.ControlVpnService { *; }
-keep class com.control.app.service.ControlWatchdogService { *; }
-keep class com.control.app.service.BootReceiver { *; }
-keep class com.control.app.ui.MainActivity { *; }
-keep class com.control.app.ui.BlockedOverlayActivity { *; }

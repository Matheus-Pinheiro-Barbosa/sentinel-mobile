# Sentinel release hardening: shrink + optimize + obfuscate (R8 full mode)
-optimizationpasses 5
-allowaccessmodification
-overloadaggressively
-repackageclasses ''
-keeppackagenames
-obfuscationdictionary obfuscation-dictionary.txt
-classobfuscationdictionary obfuscation-dictionary.txt
-packageobfuscationdictionary obfuscation-dictionary.txt
-renamesourcefileattribute SourceFile
-keepattributes SourceFile,LineNumberTable
# Entry points declared in the manifest must keep their names
-keep public class com.megatronics.sentinel.MainActivity { public protected *; }
-keep public class com.megatronics.sentinel.SentinelVpnService { public protected *; }
-keep public class com.megatronics.sentinel.GuardService { public protected *; }
# Android framework callbacks / enums safety
-keepclassmembers enum * { public static **[] values(); public static ** valueOf(java.lang.String); }
-dontwarn **

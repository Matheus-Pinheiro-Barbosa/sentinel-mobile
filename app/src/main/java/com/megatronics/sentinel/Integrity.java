package com.megatronics.sentinel;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Debug;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Anti-tamper / anti-debug checks for the release build.
 * Verifies the APK signing certificate matches the official release key,
 * the build is not debuggable, and no debugger is attached.
 * This raises the cost of repackaging; it is not absolute protection.
 */
final class Integrity {
    // SHA-256 of the official release signing certificate, XOR 0x5A encoded
    // so the plain fingerprint does not sit in the dex as a searchable string.
    private static final int[] EXPECTED = {
            107, 113, 20, 37, 147, 244, 210, 164, 154, 6, 232, 111, 96, 57, 183, 159,
            2, 234, 124, 138, 254, 11, 110, 210, 225, 17, 185, 144, 144, 154, 118, 33
    };

    private Integrity() {}

    static boolean ok(Context ctx) {
        try {
            if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return false;
            ApplicationInfo ai = ctx.getApplicationInfo();
            if ((ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) return false;
            byte[] expected = new byte[EXPECTED.length];
            for (int i = 0; i < EXPECTED.length; i++) expected[i] = (byte) (EXPECTED[i] ^ 0x5A);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Signature sig : signatures(ctx)) {
                if (Arrays.equals(md.digest(sig.toByteArray()), expected)) return true;
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private static Signature[] signatures(Context ctx) throws Exception {
        PackageManager pm = ctx.getPackageManager();
        String pkg = ctx.getPackageName();
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
            if (pi.signingInfo == null) return new Signature[0];
            Signature[] s = pi.signingInfo.hasMultipleSigners()
                    ? pi.signingInfo.getApkContentsSigners()
                    : pi.signingInfo.getSigningCertificateHistory();
            return s == null ? new Signature[0] : s;
        }
        @SuppressWarnings("deprecation")
        PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
        return pi.signatures == null ? new Signature[0] : pi.signatures;
    }
}

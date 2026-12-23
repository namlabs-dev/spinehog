package app.spinehog.mobile

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import android.view.WindowManager
import androidx.core.view.WindowCompat
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import kotlin.concurrent.thread

@InvokeArg
class SettingsArgs { lateinit var page: String }

@InvokeArg
class PackageArgs { lateinit var `package`: String }

@InvokeArg
class SwitchArgs { var on: Boolean = false }

/** Everything Spinehog needs that Android only tells through its Java API. Called from `android.rs`. */
@TauriPlugin
class DevicePlugin(private val activity: Activity) : Plugin(activity) {
  private val packages: PackageManager get() = activity.packageManager

  // ---------- Storage ----------

  @Command
  fun storageAccess(invoke: Invoke) {
    val granted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      Environment.isExternalStorageManager()
    } else {
      STORAGE.all { activity.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }
    }
    invoke.resolve(JSObject().apply { put("granted", granted) })
  }

  @Command
  fun requestStorageAccess(invoke: Invoke) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      val app = Uri.parse("package:${activity.packageName}")
      // Some phones have no page for a single app, only the list of all apps.
      open(
        invoke,
        Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, app),
        Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),
      )
      return
    }
    val prefs = activity.getSharedPreferences("device", Context.MODE_PRIVATE)
    val refusedForGood = prefs.getBoolean("asked", false) &&
      STORAGE.none { activity.shouldShowRequestPermissionRationale(it) }
    if (refusedForGood) {
      // Android no longer shows its question, so go to the page of the app instead.
      open(invoke, appPage())
    } else {
      prefs.edit().putBoolean("asked", true).apply()
      activity.requestPermissions(STORAGE, 1)
      invoke.resolve(JSObject())
    }
  }

  // ---------- Apps ----------

  @Command
  fun installedApps(invoke: Invoke) {
    thread {
      try {
        val apps = JSArray()
        for (info in packages.getInstalledApplications(0)) {
          if (info.packageName == activity.packageName || info.sourceDir == null) continue
          val system = isSystem(info)
          apps.put(JSObject().apply {
            put("package", info.packageName)
            put("label", if (system) info.packageName else packages.getApplicationLabel(info).toString())
            put("version", versionOf(info.packageName))
            put("paths", JSArray((listOf(info.sourceDir) + (info.splitSourceDirs?.toList() ?: emptyList()))))
            put("system", system)
            put("installer", if (system) "" else installerOf(info.packageName))
          })
        }
        invoke.resolve(JSObject().apply { put("apps", apps) })
      } catch (e: Exception) {
        invoke.reject(e.message ?: e.toString())
      }
    }
  }

  @Command
  fun uninstall(invoke: Invoke) {
    val target = invoke.parseArgs(PackageArgs::class.java).`package`
    open(invoke, Intent(Intent.ACTION_DELETE, Uri.fromParts("package", target, null)))
  }

  private fun isSystem(info: ApplicationInfo) = info.flags and ApplicationInfo.FLAG_SYSTEM != 0

  private fun versionOf(name: String): String =
    try { packages.getPackageInfo(name, 0).versionName ?: "" } catch (e: Exception) { "" }

  @Suppress("DEPRECATION")
  private fun installerOf(name: String): String = try {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      packages.getInstallSourceInfo(name).installingPackageName
    } else {
      packages.getInstallerPackageName(name)
    } ?: ""
  } catch (e: Exception) { "" }

  // ---------- Security settings ----------

  @Command
  fun deviceFacts(invoke: Invoke) {
    val keyguard = activity.getSystemService(KeyguardManager::class.java)
    val policy = activity.getSystemService(DevicePolicyManager::class.java)
    invoke.resolve(JSObject().apply {
      put("release", Build.VERSION.RELEASE)
      put("sdk", Build.VERSION.SDK_INT)
      put("securityPatch", Build.VERSION.SECURITY_PATCH)
      putKnown("screenLock", keyguard?.isDeviceSecure)
      putKnown("encrypted", when (policy?.storageEncryptionStatus) {
        DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
        DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY,
        DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER -> true
        DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE,
        DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED -> false
        else -> null
      })
      putKnown("adb", globalSwitch(Settings.Global.ADB_ENABLED))
      putKnown("developerOptions", globalSwitch(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED))
      put("rooted", SU_FILES.any { File(it).exists() } || Build.TAGS?.contains("test-keys") == true)
      put("accessibilityApps", labelsOf(accessibilityServices()))
      put("adminApps", labelsOf(policy?.activeAdmins ?: emptyList()))
    })
  }

  private fun JSObject.putKnown(key: String, value: Boolean?) { if (value != null) put(key, value) }

  private fun globalSwitch(name: String): Boolean? = try {
    Settings.Global.getInt(activity.contentResolver, name, 0) != 0
  } catch (e: SecurityException) { null }

  private fun accessibilityServices(): List<ComponentName> =
    (Settings.Secure.getString(activity.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: "")
      .split(':').mapNotNull(ComponentName::unflattenFromString)

  /** Names of the apps behind these components. Apps that came with the phone are not reported. */
  private fun labelsOf(components: List<ComponentName>): JSArray {
    val labels = components.map { it.packageName }.distinct().mapNotNull { name ->
      try {
        val info = packages.getApplicationInfo(name, 0)
        if (isSystem(info)) null else packages.getApplicationLabel(info).toString()
      } catch (e: PackageManager.NameNotFoundException) { null }
    }
    return JSArray(labels)
  }

  @Command
  fun openSettings(invoke: Invoke) {
    val page = invoke.parseArgs(SettingsArgs::class.java).page
    if (page !in SETTINGS_PAGES) {
      invoke.reject("unknown settings page")
      return
    }
    open(invoke, Intent("android.settings.$page"), Intent(Settings.ACTION_SETTINGS))
  }

  // ---------- Window ----------

  @Command
  fun keepAwake(invoke: Invoke) {
    val on = invoke.parseArgs(SwitchArgs::class.java).on
    activity.runOnUiThread {
      val flag = WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
      if (on) activity.window.addFlags(flag) else activity.window.clearFlags(flag)
      invoke.resolve(JSObject())
    }
  }

  /** Dark icons in the system bars on a light theme and the other way round. */
  @Command
  fun darkTheme(invoke: Invoke) {
    val dark = invoke.parseArgs(SwitchArgs::class.java).on
    activity.runOnUiThread {
      WindowCompat.getInsetsController(activity.window, activity.window.decorView).apply {
        isAppearanceLightStatusBars = !dark
        isAppearanceLightNavigationBars = !dark
      }
      invoke.resolve(JSObject())
    }
  }

  /** Space taken by the system bars, the camera cutout and the keyboard, in CSS pixels. */
  @Command
  fun insets(invoke: Invoke) {
    val i = (activity as? MainActivity)?.insets ?: Insets(0, 0, 0, 0)
    invoke.resolve(JSObject().apply {
      put("top", i.top); put("right", i.right); put("bottom", i.bottom); put("left", i.left)
    })
  }

  /** Go to the home screen; a running scan continues. */
  @Command
  fun leave(invoke: Invoke) {
    activity.moveTaskToBack(true)
    invoke.resolve(JSObject())
  }

  private fun appPage() =
    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${activity.packageName}"))

  /** Start the first of these pages that this phone has. */
  private fun open(invoke: Invoke, vararg pages: Intent) {
    var last: Exception? = null
    for (page in pages) {
      try {
        activity.startActivity(page)
        invoke.resolve(JSObject())
        return
      } catch (e: Exception) { last = e }
    }
    invoke.reject(last?.message ?: "no such page")
  }

  private companion object {
    val STORAGE = arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE)
    val SETTINGS_PAGES = setOf(
      "SETTINGS", "SECURITY_SETTINGS", "ACCESSIBILITY_SETTINGS", "APPLICATION_DEVELOPMENT_SETTINGS",
    )
    val SU_FILES = listOf(
      "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su", "/vendor/bin/su",
      "/system/app/Superuser.apk", "/data/local/bin/su", "/data/local/xbin/su", "/debug_ramdisk/su",
    )
  }
}

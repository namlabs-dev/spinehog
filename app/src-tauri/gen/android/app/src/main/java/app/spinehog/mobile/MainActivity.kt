package app.spinehog.mobile

import android.os.Bundle
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import kotlin.math.ceil

/** Space the page keeps free on each side, in CSS pixels. */
data class Insets(val top: Int, val right: Int, val bottom: Int, val left: Int)

class MainActivity : TauriActivity() {
  /** Asked for by the page when it starts; later changes are sent to it. */
  var insets = Insets(0, 0, 0, 0)
    private set

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    // WebView versions disagree on env(safe-area-inset-*), so the page gets the values from here.
    ViewCompat.setOnApplyWindowInsetsListener(webView) { _, all ->
      val i = all.getInsets(
        WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime(),
      )
      val scale = resources.displayMetrics.density
      fun css(px: Int) = ceil(px / scale).toInt()
      insets = Insets(css(i.top), css(i.right), css(i.bottom), css(i.left))
      webView.evaluateJavascript(
        "window.__spinehogInsets?.({top:${insets.top},right:${insets.right},bottom:${insets.bottom},left:${insets.left}})",
        null,
      )
      WindowInsetsCompat.CONSUMED
    }
  }
}

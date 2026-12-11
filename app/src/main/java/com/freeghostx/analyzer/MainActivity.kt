package com.freeghostx.analyzer

import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.view.Gravity
import android.view.View
import android.widget.*
import android.database.Cursor
import android.provider.OpenableColumns
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.zip.ZipInputStream
import java.util.regex.Pattern

class MainActivity : Activity() {
    private val bg = Color.rgb(8, 10, 18)
    private val panel = Color.rgb(18, 22, 35)
    private val neon = Color.rgb(0, 255, 170)
    private val purple = Color.rgb(176, 92, 255)
    private lateinit var output: TextView
    private lateinit var status: TextView
    private var lastReport = ""

    private val picker = registerForActivityResultCompat()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
    }

    private fun registerForActivityResultCompat(): (Int) -> Unit = { requestCode ->
        if (requestCode == 501) { /* handled in onActivityResult */ }
    }

    private fun buildUi() {
        val scroll = ScrollView(this).apply { setBackgroundColor(bg) }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(20, 26, 20, 24)
            setBackgroundColor(bg)
        }
        scroll.addView(root)
        setContentView(scroll)

        val brand = TextView(this).apply {
            text = "FREE GHOST X"
            textSize = 27f
            typeface = Typeface.create("sans-serif-black", Typeface.BOLD)
            setTextColor(neon)
            gravity = Gravity.CENTER
        }
        root.addView(brand)
        root.addView(label("APK / DEX INTELLIGENCE SCANNER", 12f, purple, true))
        root.addView(space(18))

        val pick = button("＋  اختيار ملف APK")
        root.addView(pick)
        pick.setOnClickListener {
            val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/vnd.android.package-archive"
            }
            startActivityForResult(i, 501)
        }

        status = label("جاهز للتحليل — اختر ملف APK للبدء", 14f, neon, false)
        status.setPadding(12, 18, 12, 18)
        root.addView(status)

        val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val export = button("تصدير التقرير")
        val copy = button("نسخ النتائج")
        actions.addView(export, LinearLayout.LayoutParams(0, -2, 1f))
        actions.addView(copy, LinearLayout.LayoutParams(0, -2, 1f))
        root.addView(actions)
        export.setOnClickListener { exportReport() }
        copy.setOnClickListener {
            if (lastReport.isBlank()) toast("لا توجد نتائج لنسخها") else {
                val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
                cm.setPrimaryClip(android.content.ClipData.newPlainText("FREE GHOST X", lastReport))
                toast("تم نسخ التقرير")
            }
        }

        root.addView(space(14))
        root.addView(label("نتائج التحليل", 18f, neon, true))
        output = TextView(this).apply {
            text = "ستظهر هنا معلومات الملف والمؤشرات والدوال المكتشفة."
            textSize = 13f
            setTextColor(Color.rgb(220, 225, 240))
            setPadding(16, 16, 16, 16)
            setBackgroundColor(panel)
            typeface = Typeface.MONOSPACE
        }
        root.addView(output)
        root.addView(space(14))
        root.addView(label("ملاحظة: النتائج مؤشرات نصية أولية وليست حكماً نهائياً على سلوك التطبيق.", 11f, Color.LTGRAY, false))
    }

    private fun label(s: String, size: Float, color: Int, bold: Boolean): TextView =
        TextView(this).apply {
            text = s; textSize = size; setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            gravity = Gravity.CENTER
        }

    private fun button(s: String) = Button(this).apply {
        text = s; textSize = 13f; setTextColor(neon)
        setBackgroundColor(panel)
        isAllCaps = false
    }

    private fun space(h: Int) = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, h)
    }


    private fun analyze(uri: Uri) {
        status.text = "جارٍ تحليل الملف..."
        Thread {
            try {
                val name = displayName(uri)
                val dexEntries = mutableListOf<String>()
                val findings = mutableListOf<Finding>()
                var totalBytes = 0L
                contentResolver.openInputStream(uri).use { raw ->
                    requireNotNull(raw) { "تعذر فتح الملف" }
                    ZipInputStream(raw).use { zip ->
                        var entry = zip.nextEntry
                        while (entry != null) {
                            if (!entry.isDirectory) {
                                val bytes = zip.readBytes()
                                totalBytes += bytes.size
                                if (entry.name.matches(Regex("(^|.*/)classes(\\d*)\\.dex"))) {
                                    dexEntries.add(entry.name)
                                    scanDex(entry.name, bytes, findings)
                                }
                                if (entry.name == "AndroidManifest.xml") {
                                    findings.add(Finding("معلومات الحزمة", "تم العثور على AndroidManifest.xml داخل APK", 20))
                                }
                            }
                            zip.closeEntry()
                            entry = zip.nextEntry
                        }
                    }
                }
                val sorted = findings.distinctBy { it.title + it.detail }.sortedByDescending { it.score }
                val report = buildString {
                    appendLine("FREE GHOST X — APK ANALYSIS")
                    appendLine("File: $name")
                    appendLine("Archive size (uncompressed entries): $totalBytes bytes")
                    appendLine("DEX files: ${dexEntries.size}")
                    appendLine("DEX: ${dexEntries.joinToString().ifBlank { "none found" }}")
                    appendLine()
                    appendLine("FINDINGS (${sorted.size})")
                    sorted.forEach {
                        appendLine("[${it.score}%] ${it.title}")
                        appendLine("  ${it.detail}")
                    }
                    appendLine()
                    appendLine("Caution: heuristic string matching only; validate findings by inspecting code and runtime behavior.")
                }
                runOnUiThread {
                    lastReport = report
                    output.text = report
                    status.text = "اكتمل التحليل • DEX: ${dexEntries.size} • مؤشرات: ${sorted.size}"
                }
            } catch (e: Exception) {
                runOnUiThread { status.text = "فشل التحليل: ${e.message ?: "خطأ غير معروف"}" }
            }
        }.start()
    }

    private data class Finding(val title: String, val detail: String, val score: Int)

    private fun scanDex(path: String, bytes: ByteArray, out: MutableList<Finding>) {
        val text = String(bytes, Charsets.ISO_8859_1)
        val strings = Pattern.compile("[\\x20-\\x7E]{4,}").matcher(text)
        val found = mutableListOf<String>()
        while (strings.find()) found.add(strings.group())
        val rules = listOf(
            Triple("الشراء داخل التطبيق", Regex("(?i)billing|purchase|buy|checkout|in.?app"), 92),
            Triple("الاشتراكات", Regex("(?i)subscription|subscribe|renewal|premium|trial"), 88),
            Triple("الإعلانات", Regex("(?i)admob|rewarded|interstitial|banner.?ad|googleads"), 82),
            Triple("الدفع", Regex("(?i)payment|paypal|stripe|google.?pay|wallet"), 80),
            Triple("التحقق والترخيص", Regex("(?i)license|entitlement|verify|signature"), 68),
            Triple("واجهات الشبكة", Regex("(?i)https?://|retrofit|okhttp|websocket"), 55),
            Triple("مؤشرات تسجيل الدخول", Regex("(?i)login|signin|authentication|oauth|token"), 50)
        )
        rules.forEach { (title, regex, score) ->
            val matches = found.filter { regex.containsMatchIn(it) }.take(12)
            if (matches.isNotEmpty()) {
                out.add(Finding(title, "$path — ${matches.size} string matches: ${matches.joinToString(" | ").take(900)}", score))
            }
        }
        val classNames = found.filter { it.startsWith("L") && it.contains("/") && it.endsWith(";") }.take(20)
        if (classNames.isNotEmpty()) out.add(Finding("أسماء أصناف محتملة", classNames.joinToString(", "), 35))
    }

    private fun displayName(uri: Uri): String {
        var result = uri.lastPathSegment ?: "selected.apk"
        val c: Cursor? = contentResolver.query(uri, null, null, null, null)
        c?.use { if (it.moveToFirst()) {
            val idx = it.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0) result = it.getString(idx) ?: result
        } }
        return result
    }

    private fun exportReport() {
        if (lastReport.isBlank()) { toast("حلّل ملفاً أولاً"); return }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
            putExtra(Intent.EXTRA_TITLE, "FREE_GHOST_X_report.txt")
        }
        startActivityForResult(intent, 502)
    }

    private fun saveReport(uri: Uri) {
        try {
            contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(lastReport) }
            toast("تم حفظ التقرير")
        } catch (e: Exception) { toast("تعذر حفظ التقرير: ${e.message}") }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null) return
        if (requestCode == 501) analyze(data.data!!)
        if (requestCode == 502) saveReport(data.data!!)
    }

    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_SHORT).show()
}

package com.example.ghostroot

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import rikka.shizuku.Shizuku
import rikka.shizuku.ShizukuRemoteProcess
import java.io.InputStreamReader

class MainActivity : Activity() {

    private val REQ_SHIZUKU = 1001
    private val REQ_PICK_KO = 2002
    private val REQ_PICK_KSUD = 2003

    private lateinit var status: TextView
    private lateinit var output: TextView
    private lateinit var input: EditText
    private var pending: (() -> Unit)? = null
    private val logBuf = StringBuffer()

    private val listener = Shizuku.OnRequestPermissionResultListener { req, res ->
        if (req == REQ_SHIZUKU && res == PackageManager.PERMISSION_GRANTED) pending?.invoke()
        pending = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }

        status = TextView(this).apply { text = "Idle"; textSize = 14f }

        val activate = Button(this).apply { text = "1. Activate Root (GhostLock via Shizuku)" }
        val pushKsud = Button(this).apply { text = "2. Import ksud binary" }
        val loadKo = Button(this).apply { text = "3. Import & late-load kernelsu.ko" }
        val verify = Button(this).apply { text = "4. Verify KernelSU status" }
        input = EditText(this).apply { hint = "command (e.g. id)"; setSingleLine(true) }
        val runBtn = Button(this).apply { text = "Run as root (@ghostd)" }
        output = TextView(this).apply { text = ""; textSize = 12f }
        val scroll = ScrollView(this).apply { addView(output) }

        root.addView(status)
        root.addView(activate)
        root.addView(pushKsud)
        root.addView(loadKo)
        root.addView(verify)
        root.addView(input)
        root.addView(runBtn)
        root.addView(scroll)
        setContentView(root)

        Shizuku.addRequestPermissionResultListener(listener)

        activate.setOnClickListener { withShizuku { runExploit() } }
        pushKsud.setOnClickListener { pickFile(REQ_PICK_KSUD) }
        loadKo.setOnClickListener { pickFile(REQ_PICK_KO) }
        verify.setOnClickListener { verifyKernelSu() }
        runBtn.setOnClickListener { runSocketCommand(input.text.toString()) }
    }

    override fun onDestroy() {
        Shizuku.removeRequestPermissionResultListener(listener)
        super.onDestroy()
    }

    private fun withShizuku(action: () -> Unit) {
        if (!Shizuku.pingBinder()) {
            status.text = "Shizuku not running — start it first"
            return
        }
        if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
            action()
        } else {
            pending = action
            Shizuku.requestPermission(REQ_SHIZUKU)
        }
    }

    private fun append(text: String) {
        synchronized(logBuf) { logBuf.append(text).append('\n') }
        runOnUiThread { output.text = logBuf.toString() }
    }

    // ---------- File picker ----------

    private fun pickFile(requestCode: Int) {
        val intent = Intent(Intent.ACTION_GET_CONTENT).apply { type = "*/*" }
        startActivityForResult(intent, requestCode)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null) return
        val uri = data.data!!
        when (requestCode) {
            REQ_PICK_KSUD -> {
                val name = displayName(uri)
                append("[*] Importing ksud from: $name")
                withShizuku { pushFile(uri, "/data/local/tmp/ksud", "ksud") }
            }
            REQ_PICK_KO -> {
                val name = displayName(uri)
                if (name?.endsWith(".ko") != true) {
                    append("[!] Selected file is not .ko ($name)")
                    return
                }
                append("[*] Importing module from: $name")
                withShizuku { pushAndLateLoadKo(uri, name) }
            }
        }
    }

    private fun displayName(uri: Uri): String? {
        var name: String? = null
        contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (c.moveToFirst() && idx >= 0) name = c.getString(idx)
        }
        return name
    }

    // ---------- Push any file via Shizuku ----------

    private fun pushFile(uri: Uri, dest: String, label: String) {
        Thread {
            try {
                val bytes = contentResolver.openInputStream(uri)!!.use { it.readBytes() }
                val p = Shizuku.newProcess(
                    arrayOf("/system/bin/sh", "-c", "cat > $dest && chmod 755 $dest"),
                    null, null
                )
                p.outputStream.use { it.write(bytes) }
                p.waitFor()
                val err = p.errorStream.bufferedReader().readText()
                append("[+] Pushed $label (${bytes.size} bytes) to $dest")
                if (err.isNotBlank()) append("[push $label] $err")
                runOnUiThread { status.text = "$label imported" }
            } catch (e: Exception) {
                append("[!] push $label failed: ${e.message}")
            }
        }.start()
    }

    // ---------- Step 1: GhostLock exploit ----------

    private fun installAsset(name: String, dest: String) {
        val bytes = assets.open(name).readBytes()
        val p: ShizukuRemoteProcess = Shizuku.newProcess(
            arrayOf("/system/bin/sh", "-c", "cat > $dest && chmod 755 $dest"),
            null, null
        )
        p.outputStream.use { it.write(bytes) }
        p.waitFor()
    }

    private fun runExploit() {
        status.text = "Installing binaries..."
        Thread {
            try {
                installAsset("ghostd", "/data/local/tmp/ghostd")
                installAsset("su", "/data/local/tmp/su")
                runOnUiThread { status.text = "Running exploit..." }
                append("[*] launching ghostd via Shizuku (shell)")

                val p = Shizuku.newProcess(arrayOf("/data/local/tmp/ghostd"), null, null)
                val t1 = Thread {
                    try {
                        InputStreamReader(p.inputStream).buffered().forEachLine { append(it) }
                    } catch (_: Exception) {}
                }
                val t2 = Thread {
                    try {
                        InputStreamReader(p.errorStream).buffered().forEachLine { append(it) }
                    } catch (_: Exception) {}
                }
                t1.start(); t2.start()
                val code = p.waitFor()
                t1.join(2000); t2.join(2000)
                append("[*] exploit exit=$code")
                runOnUiThread { status.text = "Exploit exit=$code, probing socket..." }

                Thread.sleep(800)
                runSocketCommand("id")
            } catch (e: Exception) {
                append("[!] ${e.message}")
                runOnUiThread { status.text = "Error: ${e.message}" }
            }
        }.start()
    }

    // ---------- Step 3: Push .ko + ksud late-load ----------

    private fun pushAndLateLoadKo(uri: Uri, name: String) {
        Thread {
            try {
                val bytes = contentResolver.openInputStream(uri)!!.use { it.readBytes() }
                val dest = "/data/local/tmp/kernelsu.ko"
                val p0 = Shizuku.newProcess(
                    arrayOf("/system/bin/sh", "-c", "cat > $dest && chmod 644 $dest"),
                    null, null
                )
                p0.outputStream.use { it.write(bytes) }
                p0.waitFor()
                append("[+] Pushed $name (${bytes.size} bytes) → $dest")

                // Must run ksud through GhostLock's root context, not directly from shell,
                // because late-load needs CAP_SYS_MODULE.
                // Use the @ghostd socket to execute the command as root.
                val cmd = "/data/local/tmp/ksud late-load " +
                          "--kmi android12-5.10 --allow-shell " +
                          "--package-name me.weishu.kernelsu"
                append("[*] Running via @ghostd: $cmd")
                val result = sendRootCommand(cmd)
                append("[ksud]\n$result")
            } catch (e: Exception) {
                append("[!] late-load failed: ${e.message}")
            }
        }.start()
    }

    // ---------- Step 4: Verify ----------

    private fun verifyKernelSu() {
        Thread {
            try {
                val cmd = ("echo '--- /proc/modules ---'; grep -i kernelsu /proc/modules || true; " +
                           "echo '--- ksud debug ---'; /data/local/tmp/ksud debug info 2>&1 || true; " +
                           "echo '--- su context ---'; /system/bin/su -c id 2>&1 || true")
                val result = sendRootCommand(cmd)
                append("[verify]\n$result")
            } catch (e: Exception) {
                append("[!] verify failed: ${e.message}")
            }
        }.start()
    }

    // ---------- Root socket ----------

    private fun sendRootCommand(cmd: String): String {
        val s = LocalSocket()
        s.connect(LocalSocketAddress("ghostd", LocalSocketAddress.Namespace.ABSTRACT))
        s.outputStream.write((cmd + "\n").toByteArray())
        s.outputStream.flush()
        val text = InputStreamReader(s.inputStream).buffered().readText()
        s.close()
        return text
    }

    private fun runSocketCommand(cmd: String) {
        if (cmd.isBlank()) return
        Thread {
            try {
                val text = sendRootCommand(cmd)
                append("[root] $cmd\n$text")
                runOnUiThread { status.text = "Root active" }
            } catch (e: Exception) {
                append("[socket] ${e.message}")
                runOnUiThread { status.text = "No root socket (retry/reboot)" }
            }
        }.start()
    }
}

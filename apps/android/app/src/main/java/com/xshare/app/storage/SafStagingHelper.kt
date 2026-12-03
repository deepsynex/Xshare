package com.xshare.app.storage

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.documentfile.provider.DocumentFile
import java.io.File

/**
 * Streams Android Scoped Storage `content://` URIs and SAF folder trees into app-private
 * staging paths using constant-size 512 KiB buffers so large videos never exhaust RAM.
 */
object SafStagingHelper {
    private const val STREAM_BUFFER_BYTES = 512 * 1024

    fun stageFiles(context: Context, uris: List<Uri>): List<String> {
        val stageRoot = File(context.cacheDir, "xshare_outbox").apply { mkdirs() }
        val staged = mutableListOf<String>()
        for (uri in uris) {
            val displayName = resolveDisplayName(context, uri)
            val target = File(stageRoot, sanitizeLeaf(displayName))
            streamUriToFile(context, uri, target)
            staged.add(target.absolutePath)
        }
        return staged
    }

    fun stageFolderTree(context: Context, treeUri: Uri): List<String> {
        val docRoot = DocumentFile.fromTreeUri(context, treeUri) ?: return emptyList()
        val folderName = sanitizeLeaf(docRoot.name ?: "SharedFolder")
        val rootOut = File(File(context.cacheDir, "xshare_outbox"), folderName).apply { mkdirs() }
        copyTreeRecursive(context, docRoot, rootOut)
        return listOf(rootOut.absolutePath)
    }

    private fun copyTreeRecursive(context: Context, doc: DocumentFile, destDir: File) {
        for (child in doc.listFiles()) {
            val safeName = sanitizeLeaf(child.name ?: "item")
            if (child.isDirectory) {
                val sub = File(destDir, safeName).apply { mkdirs() }
                copyTreeRecursive(context, child, sub)
            } else if (child.isFile) {
                streamUriToFile(context, child.uri, File(destDir, safeName))
            }
        }
    }

    private fun streamUriToFile(context: Context, uri: Uri, dest: File) {
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        context.contentResolver.openInputStream(uri)?.use { input ->
            dest.outputStream().use { output ->
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    output.write(buf, 0, read)
                }
            }
        }
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) return c.getString(idx) ?: "file.bin"
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "file.bin"
    }

    private fun sanitizeLeaf(name: String): String =
        name.replace('/', '_').replace('\\', '_').replace("..", "_")
}

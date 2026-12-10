/*
 * Copyright 2026 Code Intelligence GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.code_intelligence.jazzer.sanitizers

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh
import com.code_intelligence.jazzer.api.HookType
import com.code_intelligence.jazzer.api.Jazzer
import com.code_intelligence.jazzer.api.MethodHook
import com.code_intelligence.jazzer.api.MethodHooks
import org.w3c.dom.Document
import java.lang.invoke.MethodHandle
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import javax.xml.stream.XMLStreamReader

/**
 * Detects XML external entity (XXE) injection that discloses the contents of local files.
 *
 * Guides the input of XML parsers towards an external entity that includes a canary file into the
 * document and reports a finding when the parser hands the canary file's contents to the
 * application, i.e., when an attacker who can observe the parsed document can read local files:
 * - DOM: The contents are part of the document returned by `DocumentBuilder.parse`, by
 *   `LSParser.parse` or `parseURI`, or by `getDocument` of the native Apache Xerces `DOMParser`.
 * - SAX: The contents are passed to a `ContentHandler`.
 * - StAX: The contents are returned as text by a stream or event reader, including via
 *   `getTextCharacters`.
 *
 * Parsing that never hands the contents to the application, e.g. SAX parsing without a
 * `ContentHandler`, can't disclose them and isn't reported.
 *
 * XXE that leads to network connections is reported by [ServerSideRequestForgery] with guidance
 * from [XmlParserSsrfGuidance].
 */
@Suppress("unused_parameter", "unused")
object XmlExternalEntity {
    // The payload has to fit into a table of recent compares entry, so it refers to the canary file by
    // a short absolute path rather than one in the temporary directory. Parsers resolve it against the
    // base URI of the document, which is the working directory for documents read from streams.
    private const val CANARY_PATH = "/tmp/jazzer-xxe"
    private const val CANARY_CONTENT = "jazzer-xxe-canary-4a7f8b2e91c35d06"
    private const val FILE_INCLUSION = "<!DOCTYPE x[<!ENTITY e SYSTEM \"$CANARY_PATH\">]><x>&e;</x>"

    init {
        require(FILE_INCLUSION.length <= 64) {
            "XML exploit must fit in a table of recent compares entry (64 bytes)"
        }
    }

    // Guiding towards the payload is only useful if the parser can read the canary file. It is only
    // created once an XML parser is used and kept afterwards, as concurrently running fuzzers share
    // it.
    private val canaryFileAvailable by lazy { createCanaryFile() }

    private fun createCanaryFile(): Boolean =
        runCatching {
            val canary = Paths.get(CANARY_PATH)
            if (!hasCanaryContent(canary)) {
                // On JDK 8, createDirectories fails for symlinks to directories, such as /tmp on macOS.
                if (!Files.isDirectory(canary.parent)) {
                    Files.createDirectories(canary.parent)
                }
                // Replace the file atomically so that concurrently running fuzzers never read partial
                // contents. This also replaces symlinks rather than writing to their targets.
                val tmp = Files.createTempFile(canary.parent, canary.fileName.toString(), null)
                try {
                    Files.write(tmp, CANARY_CONTENT.toByteArray())
                    // Fuzzers of other users may share the canary file.
                    runCatching { Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-r--r--")) }
                    Files.move(tmp, canary, StandardCopyOption.ATOMIC_MOVE)
                } finally {
                    Files.deleteIfExists(tmp)
                }
            }
            hasCanaryContent(canary)
        }.getOrDefault(false)

    private fun hasCanaryContent(path: Path): Boolean =
        Files.isRegularFile(path) &&
            Files.size(path) == CANARY_CONTENT.length.toLong() &&
            String(Files.readAllBytes(path)) == CANARY_CONTENT

    // Parsers may split text across calls, e.g. Apache Xerces passes the first four characters of an
    // external entity to the handler separately, so the canary may begin in the previous text.
    private val previousTextTail = ThreadLocal.withInitial { "" }

    private fun reportIfCanaryInText(text: String) {
        val combined = previousTextTail.get() + text
        previousTextTail.set(combined.takeLast(CANARY_CONTENT.length - 1))
        reportIfCanaryIncluded(combined)
    }

    private fun reportIfCanaryIncluded(text: String?) {
        if (text == null || CANARY_CONTENT !in text) {
            return
        }
        Jazzer.reportFindingFromHook(
            FuzzerSecurityIssueHigh(
                "XML External Entity (XXE) Injection\n" +
                    "The XML parser returned the contents of the local file $CANARY_PATH, which the " +
                    "input included via an external entity.\n" +
                    "Attackers who can observe the parsed document can read arbitrary local files. " +
                    "Disallow DOCTYPE declarations or external entities when parsing untrusted XML.",
            ),
        )
    }

    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.xml.parsers.DocumentBuilder",
            targetMethod = "parse",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.xml.parsers.SAXParser",
            targetMethod = "parse",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.xml.sax.XMLReader",
            targetMethod = "parse",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.xml.stream.XMLInputFactory",
            targetMethod = "createXMLStreamReader",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.xml.stream.XMLInputFactory",
            targetMethod = "createXMLEventReader",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.w3c.dom.ls.LSParser",
            targetMethod = "parse",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.w3c.dom.ls.LSParser",
            targetMethod = "parseURI",
        ),
        // Covers the native Apache Xerces DOMParser and SAXParser as well as their subclasses.
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.apache.xerces.parsers.XMLParser",
            targetMethod = "parse",
        ),
    )
    @JvmStatic
    fun guideTowardsFileInclusion(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        // libFuzzer only uses the needle, so there's no need to peek at the input.
        if (canaryFileAvailable) {
            Jazzer.guideTowardsContainment("", FILE_INCLUSION, hookId)
        }
    }

    /**
     * Before JDK 25, the JDK's XML parser prints the stack trace of an internal `EOFException` when
     * the input ends within a markup declaration in the internal DTD subset, which the guidance makes
     * common. This would flood the fuzzer output with stack traces that aren't findings.
     */
    @MethodHook(
        type = HookType.REPLACE,
        targetClassName = "java.io.EOFException",
        targetMethod = "printStackTrace",
        targetMethodDescriptor = "()V",
        additionalClassesToHook = ["com.sun.org.apache.xerces.internal.impl.XMLDocumentScannerImpl\$DTDDriver"],
    )
    @JvmStatic
    fun suppressPrematureEofStackTrace(
        method: MethodHandle,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        val origin = (thisObject as? Throwable)?.stackTrace?.firstOrNull()?.className
        if (origin?.startsWith("com.sun.org.apache.xerces.internal.") != true) {
            method.invokeWithArguments(thisObject)
        }
    }

    @MethodHooks(
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "javax.xml.parsers.DocumentBuilder",
            targetMethod = "parse",
        ),
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "org.w3c.dom.ls.LSParser",
            targetMethod = "parse",
        ),
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "org.w3c.dom.ls.LSParser",
            targetMethod = "parseURI",
        ),
        // AbstractDOMParser isn't abstract, so calls on DOMParser need their own hook.
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "org.apache.xerces.parsers.AbstractDOMParser",
            targetMethod = "getDocument",
        ),
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "org.apache.xerces.parsers.DOMParser",
            targetMethod = "getDocument",
        ),
    )
    @JvmStatic
    fun checkDocument(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
        returnValue: Any?,
    ) {
        val document = returnValue as? Document ?: return
        reportIfCanaryIncluded(runCatching { document.documentElement?.textContent }.getOrNull())
    }

    // The JDK's SAX parser passes character data to handlers in AbstractSAXParser.
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.xml.sax.ContentHandler",
            targetMethod = "characters",
            additionalClassesToHook = ["com.sun.org.apache.xerces.internal.parsers.AbstractSAXParser"],
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.xml.sax.DocumentHandler",
            targetMethod = "characters",
            additionalClassesToHook = ["com.sun.org.apache.xerces.internal.parsers.AbstractSAXParser"],
        ),
    )
    @JvmStatic
    fun checkSaxCharacters(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        val ch = arguments.getOrNull(0) as? CharArray ?: return
        val start = arguments.getOrNull(1) as? Int ?: return
        val length = arguments.getOrNull(2) as? Int ?: return
        reportIfCanaryInText(textOf(ch, start, length) ?: return)
    }

    private fun textOf(
        chars: CharArray,
        start: Int,
        length: Int,
    ): String? = if (start < 0 || length < 0 || start > chars.size - length) null else String(chars, start, length)

    // The JDK's event readers obtain the text of the events they create in XMLEventAllocatorImpl.
    @MethodHooks(
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "javax.xml.stream.XMLStreamReader",
            targetMethod = "getText",
            additionalClassesToHook = ["com.sun.xml.internal.stream.events.XMLEventAllocatorImpl"],
        ),
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "javax.xml.stream.XMLStreamReader",
            targetMethod = "getElementText",
        ),
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "javax.xml.stream.XMLEventReader",
            targetMethod = "getElementText",
        ),
        MethodHook(
            type = HookType.AFTER,
            targetClassName = "javax.xml.stream.events.Characters",
            targetMethod = "getData",
        ),
    )
    @JvmStatic
    fun checkStaxText(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
        returnValue: Any?,
    ) {
        reportIfCanaryInText(returnValue as? String ?: return)
    }

    /**
     * `getTextCharacters()` returns a buffer that contains the text at offset `getTextStart()` with
     * length `getTextLength()`. `getTextCharacters(sourceStart, target, targetStart, length)` copies
     * the text into `target` and returns the number of copied characters.
     */
    @MethodHook(
        type = HookType.AFTER,
        targetClassName = "javax.xml.stream.XMLStreamReader",
        targetMethod = "getTextCharacters",
    )
    @JvmStatic
    fun checkStaxTextCharacters(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
        returnValue: Any?,
    ) {
        val text =
            if (arguments.isEmpty()) {
                val reader = thisObject as? XMLStreamReader ?: return
                val chars = returnValue as? CharArray ?: return
                runCatching { textOf(chars, reader.textStart, reader.textLength) }.getOrNull()
            } else {
                val target = arguments.getOrNull(1) as? CharArray ?: return
                val targetStart = arguments.getOrNull(2) as? Int ?: return
                val copied = returnValue as? Int ?: return
                textOf(target, targetStart, copied)
            }
        reportIfCanaryInText(text ?: return)
    }
}
